using System;
using System.Collections.Generic;
using System.Formats.Asn1;
using System.Numerics;

namespace probe.Core
{
    /// <summary>Fields extracted from a DER-encoded X.509 certificate, plus weakness findings.</summary>
    public sealed class TlsCertificateInfo
    {
        public string Subject { get; set; } = string.Empty;
        public string Issuer { get; set; } = string.Empty;
        public string SerialNumber { get; set; } = string.Empty;
        public string SignatureAlgorithm { get; set; } = string.Empty;
        public string PublicKeyAlgorithm { get; set; } = string.Empty;
        public int PublicKeyBits { get; set; }
        public DateTime? NotBefore { get; set; }
        public DateTime? NotAfter { get; set; }
        public List<string> SubjectAlternativeNames { get; set; } = new();
        public bool IsSelfSigned { get; set; }
        public bool IsExpired { get; set; }
        public bool IsNotYetValid { get; set; }
        public List<string> Weaknesses { get; set; } = new();
    }

    /// <summary>A single Certificate Transparency Signed Certificate Timestamp (RFC 6962) embedded in a certificate.</summary>
    public sealed class SctInfo
    {
        public int Version { get; set; }
        public string LogId { get; set; } = string.Empty;
        public DateTime Timestamp { get; set; }
        public string HashAlgorithm { get; set; } = string.Empty;
        public string SignatureAlgorithm { get; set; } = string.Empty;
        public string Signature { get; set; } = string.Empty;
    }

    /// <summary>
    /// Minimal direct X.509 certificate parser over <see cref="AsnReader"/>, independent of
    /// <see cref="System.Security.Cryptography.X509Certificates.X509Certificate2"/> and SslStream.
    /// Extracts subject/issuer/SAN/validity/public-key/signature fields and flags common weaknesses.
    /// </summary>
    public static class CertificateParser
    {
        public static TlsCertificateInfo Parse(byte[] der)
        {
            var cert = new TlsCertificateInfo();
            try
            {
                var root = new AsnReader(der, AsnEncodingRules.DER);
                AsnReader certificate = root.ReadSequence();

                AsnReader tbs = certificate.ReadSequence();

                // version [0] EXPLICIT (optional)
                if (tbs.PeekTag().HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 0)))
                {
                    AsnReader version = tbs.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0));
                    version.ReadInteger();
                }

                cert.SerialNumber = tbs.ReadInteger().ToString("X");

                (string sigOid, _) = ReadAlgorithmIdentifier(tbs.ReadSequence());
                cert.SignatureAlgorithm = GetAlgorithmName(sigOid);

                cert.Issuer = ReadName(tbs.ReadSequence());

                AsnReader validity = tbs.ReadSequence();
                cert.NotBefore = ReadTime(validity);
                cert.NotAfter = ReadTime(validity);

                cert.Subject = ReadName(tbs.ReadSequence());

                AsnReader spki = tbs.ReadSequence();
                (string keyOid, byte[]? keyParams) = ReadAlgorithmIdentifier(spki.ReadSequence());
                cert.PublicKeyAlgorithm = GetAlgorithmName(keyOid);
                byte[] keyBits = spki.ReadBitString(out _);
                cert.PublicKeyBits = ReadKeyBits(keyOid, keyParams, keyBits);

                // optional issuerUniqueID [1] / subjectUniqueID [2] / extensions [3]
                while (tbs.HasData)
                {
                    Asn1Tag tag = tbs.PeekTag();
                    if (tag.HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 3)))
                    {
                        AsnReader extensionsOuter = tbs.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 3));
                        AsnReader extensions = extensionsOuter.ReadSequence();
                        while (extensions.HasData)
                        {
                            AsnReader extension = extensions.ReadSequence();
                            string oid = extension.ReadObjectIdentifier();
                            if (extension.HasData && extension.PeekTag() == Asn1Tag.Boolean)
                            {
                                extension.ReadBoolean();
                            }

                            byte[] extValue = extension.ReadOctetString();
                            if (oid == "2.5.29.17") // subjectAltName
                            {
                                ReadSubjectAltNames(extValue, cert.SubjectAlternativeNames);
                            }
                        }
                    }
                    else
                    {
                        tbs.ReadEncodedValue();
                    }
                }

                Evaluate(cert);
            }
            catch (Exception ex)
            {
                cert.Weaknesses.Add($"parse error: {ex.Message}");
            }

            return cert;
        }

        private static (string Oid, byte[]? Parameters) ReadAlgorithmIdentifier(AsnReader sequence)
        {
            string oid = sequence.ReadObjectIdentifier();
            byte[]? parameters = sequence.HasData ? sequence.ReadEncodedValue().ToArray() : null;
            return (oid, parameters);
        }

        private static string ReadName(AsnReader name)
        {
            var commonNames = new List<string>();
            while (name.HasData)
            {
                AsnReader rdn = name.ReadSetOf();
                while (rdn.HasData)
                {
                    AsnReader atv = rdn.ReadSequence();
                    string oid = atv.ReadObjectIdentifier();
                    string value = ReadAnyString(atv);
                    if (oid == "2.5.4.3") // commonName
                    {
                        commonNames.Add(value);
                    }
                }
            }

            return string.Join(", ", commonNames);
        }

        private static string ReadAnyString(AsnReader reader)
        {
            Asn1Tag tag = reader.PeekTag();
            if (tag.TagClass == TagClass.Universal)
            {
                switch (tag.TagValue)
                {
                    case (int)UniversalTagNumber.UTF8String:
                        return reader.ReadCharacterString(UniversalTagNumber.UTF8String);
                    case (int)UniversalTagNumber.PrintableString:
                        return reader.ReadCharacterString(UniversalTagNumber.PrintableString);
                    case (int)UniversalTagNumber.IA5String:
                        return reader.ReadCharacterString(UniversalTagNumber.IA5String);
                    case (int)UniversalTagNumber.BMPString:
                        return reader.ReadCharacterString(UniversalTagNumber.BMPString);
                    case (int)UniversalTagNumber.TeletexString:
                        return reader.ReadCharacterString(UniversalTagNumber.TeletexString);
                }
            }

            reader.ReadEncodedValue();
            return string.Empty;
        }

        private static DateTime? ReadTime(AsnReader reader)
        {
            Asn1Tag tag = reader.PeekTag();
            if (tag.TagValue == (int)UniversalTagNumber.UtcTime)
            {
                return reader.ReadUtcTime().UtcDateTime;
            }

            return reader.ReadGeneralizedTime().UtcDateTime;
        }

        private static void ReadSubjectAltNames(byte[] value, List<string> names)
        {
            try
            {
                var reader = new AsnReader(value, AsnEncodingRules.DER);
                AsnReader generalNames = reader.ReadSequence();
                while (generalNames.HasData)
                {
                    Asn1Tag tag = generalNames.PeekTag();
                    if (tag.HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 2))) // dNSName
                    {
                        names.Add(generalNames.ReadCharacterString(UniversalTagNumber.IA5String, new Asn1Tag(TagClass.ContextSpecific, 2)));
                    }
                    else if (tag.HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 7))) // iPAddress
                    {
                        byte[] ip = generalNames.ReadOctetString(new Asn1Tag(TagClass.ContextSpecific, 7)).ToArray();
                        names.Add(FormatIpAddress(ip));
                    }
                    else
                    {
                        generalNames.ReadEncodedValue();
                    }
                }
            }
            catch
            {
                // Ignore malformed SAN values.
            }
        }

        private static string FormatIpAddress(byte[] ip)
        {
            return ip.Length switch
            {
                4 => $"{ip[0]}.{ip[1]}.{ip[2]}.{ip[3]}",
                16 => new System.Net.IPAddress(ip).ToString(),
                _ => string.Empty
            };
        }

        private static int ReadKeyBits(string keyOid, byte[]? parameters, byte[] keyBits)
        {
            try
            {
                if (keyOid == "1.2.840.113549.1.1.1") // rsaEncryption
                {
                    var reader = new AsnReader(keyBits, AsnEncodingRules.DER);
                    AsnReader rsa = reader.ReadSequence();
                    BigInteger modulus = rsa.ReadInteger();
                    return (int)modulus.GetBitLength();
                }

                if (keyOid == "1.2.840.10045.2.1") // id-ecPublicKey
                {
                    string? curveOid = ReadCurveOid(parameters);
                    return curveOid switch
                    {
                        "1.2.840.10045.3.1.7" => 256, // secp256r1 / P-256
                        "1.3.132.0.34" => 384,       // secp384r1
                        "1.3.132.0.35" => 521,       // secp521r1
                        "1.3.132.0.10" => 256,       // secp256k1
                        _ => 0
                    };
                }

                if (keyOid == "1.3.101.112") // Ed25519
                {
                    return 256;
                }
            }
            catch
            {
                // Ignore key-size parse failures.
            }

            return 0;
        }

        private static string? ReadCurveOid(byte[]? parameters)
        {
            if (parameters is null || parameters.Length == 0)
            {
                return null;
            }

            var reader = new AsnReader(parameters, AsnEncodingRules.DER);
            return reader.ReadObjectIdentifier();
        }

        private static string GetAlgorithmName(string oid)
        {
            return oid switch
            {
                "1.2.840.113549.1.1.1" => "RSA",
                "1.2.840.10045.2.1" => "EC",
                "1.3.101.112" => "Ed25519",
                "1.2.840.113549.1.1.4" => "MD5withRSA",
                "1.2.840.113549.1.1.5" => "SHA1withRSA",
                "1.2.840.113549.1.1.11" => "SHA256withRSA",
                "1.2.840.113549.1.1.12" => "SHA384withRSA",
                "1.2.840.113549.1.1.13" => "SHA512withRSA",
                "1.2.840.10045.4.3.1" => "ECDSAwithSHA1",
                "1.2.840.10045.4.3.2" => "ECDSAwithSHA256",
                "1.2.840.10045.4.3.3" => "ECDSAwithSHA384",
                "1.2.840.10045.4.3.4" => "ECDSAwithSHA512",
                _ => oid
            };
        }

        private static void Evaluate(TlsCertificateInfo cert)
        {
            DateTime now = DateTime.UtcNow;
            cert.IsExpired = cert.NotAfter.HasValue && cert.NotAfter.Value < now;
            cert.IsNotYetValid = cert.NotBefore.HasValue && cert.NotBefore.Value > now;
            cert.IsSelfSigned = !string.IsNullOrEmpty(cert.Subject) && cert.Subject == cert.Issuer;

            if (cert.IsExpired)
            {
                cert.Weaknesses.Add("Expired");
            }

            if (cert.IsNotYetValid)
            {
                cert.Weaknesses.Add("Not yet valid");
            }

            if (cert.IsSelfSigned)
            {
                cert.Weaknesses.Add("Self-signed");
            }

            if (cert.PublicKeyAlgorithm == "RSA" && cert.PublicKeyBits > 0 && cert.PublicKeyBits < 2048)
            {
                cert.Weaknesses.Add($"Weak RSA key ({cert.PublicKeyBits} bits < 2048)");
            }

            if (cert.SignatureAlgorithm.Contains("MD5", StringComparison.OrdinalIgnoreCase) ||
                cert.SignatureAlgorithm.Contains("SHA1", StringComparison.OrdinalIgnoreCase))
            {
                cert.Weaknesses.Add($"Weak signature algorithm ({cert.SignatureAlgorithm})");
            }
        }

        /// <summary>Flags a hostname mismatch on the leaf certificate if it does not cover <paramref name="host"/>.</summary>
        public static void EvaluateHostname(TlsCertificateInfo leaf, string host)
        {
            if (string.IsNullOrEmpty(host))
            {
                return;
            }

            if (MatchesHostname(host, leaf.SubjectAlternativeNames) || MatchesHostname(host, new[] { leaf.Subject }))
            {
                return;
            }

            leaf.Weaknesses.Add($"Hostname mismatch: certificate does not cover '{host}'");
        }

        /// <summary>Flags chain discontinuities and an incomplete (non-self-signed) root.</summary>
        public static void EvaluateChain(IReadOnlyList<TlsCertificateInfo> chain)
        {
            if (chain.Count == 0)
            {
                return;
            }

            for (int i = 0; i < chain.Count - 1; i++)
            {
                if (chain[i].Issuer != chain[i + 1].Subject)
                {
                    chain[i].Weaknesses.Add(
                        $"Chain break: issuer '{chain[i].Issuer}' does not match next subject '{chain[i + 1].Subject}'");
                }
            }

            TlsCertificateInfo last = chain[chain.Count - 1];
            if (!last.IsSelfSigned)
            {
                last.Weaknesses.Add("Incomplete chain: final certificate is not self-signed (missing root/intermediate)");
            }
        }

        private static bool MatchesHostname(string host, IEnumerable<string> names)
        {
            foreach (string name in names)
            {
                if (string.IsNullOrEmpty(name))
                {
                    continue;
                }

                if (string.Equals(name, host, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }

                if (name.StartsWith("*.", StringComparison.Ordinal) &&
                    host.EndsWith(name.Substring(1), StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }

            return false;
        }

        /// <summary>
        /// Extracts the Certificate Transparency SCTs embedded in the <c>signed_certificate_timestamp</c>
        /// X.509 extension (OID 1.3.6.1.4.1.11129.2.4.2). Returns an empty list when the extension is absent.
        /// </summary>
        public static List<SctInfo> ParseScts(byte[] der)
        {
            var scts = new List<SctInfo>();
            byte[]? list = FindExtensionValue(der, "1.3.6.1.4.1.11129.2.4.2");
            if (list is null || list.Length < 2)
            {
                return scts;
            }

            // SignedCertificateTimestampList = uint16 total_length || SerializedSCT* (no per-SCT length prefix;
            // each SCT's extent is determined by its internal structure).
            int totalLength = (list[0] << 8) | list[1];
            int end = Math.Min(list.Length, 2 + totalLength);
            int offset = 2;
            while (offset < end)
            {
                SctInfo? sct = ParseSct(list.AsSpan(offset, end - offset), out int consumed);
                if (sct is null || consumed <= 0)
                {
                    break;
                }

                scts.Add(sct);
                offset += consumed;
            }

            return scts;
        }

        private static SctInfo? ParseSct(ReadOnlySpan<byte> sct, out int consumed)
        {
            consumed = 0;
            // SerializedSCT = version(1) || log_id(32) || timestamp(8) || extensions || DigitallySigned.
            if (sct.Length < 1 + 32 + 8 + 2 + 2 + 2)
            {
                return null;
            }

            var info = new SctInfo { Version = sct[0] };
            info.LogId = Convert.ToHexString(sct.Slice(1, 32));

            ulong millis = 0;
            for (int i = 0; i < 8; i++)
            {
                millis = (millis << 8) | sct[1 + 32 + i];
            }

            info.Timestamp = DateTimeOffset.FromUnixTimeMilliseconds((long)millis).UtcDateTime;

            int offset = 1 + 32 + 8;
            int extensionsLength = (sct[offset] << 8) | sct[offset + 1];
            offset += 2 + extensionsLength;

            if (offset + 4 > sct.Length)
            {
                return null;
            }

            info.HashAlgorithm = GetSctHashName(sct[offset]);
            info.SignatureAlgorithm = GetSctSignatureName(sct[offset + 1]);
            int signatureLength = (sct[offset + 2] << 8) | sct[offset + 3];
            offset += 4;
            if (offset + signatureLength > sct.Length)
            {
                return null;
            }

            info.Signature = Convert.ToHexString(sct.Slice(offset, signatureLength));
            consumed = offset + signatureLength;
            return info;
        }

        private static byte[]? FindExtensionValue(byte[] der, string oid)
        {
            try
            {
                var root = new AsnReader(der, AsnEncodingRules.DER);
                AsnReader certificate = root.ReadSequence();
                AsnReader tbs = certificate.ReadSequence();

                if (tbs.PeekTag().HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 0)))
                {
                    tbs.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0));
                }

                tbs.ReadInteger();  // serial
                tbs.ReadSequence(); // signature algorithm
                tbs.ReadSequence(); // issuer
                tbs.ReadSequence(); // validity
                tbs.ReadSequence(); // subject
                tbs.ReadSequence(); // subjectPublicKeyInfo

                while (tbs.HasData)
                {
                    Asn1Tag tag = tbs.PeekTag();
                    if (tag.HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 3)))
                    {
                        AsnReader extensionsOuter = tbs.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 3));
                        AsnReader extensions = extensionsOuter.ReadSequence();
                        while (extensions.HasData)
                        {
                            AsnReader extension = extensions.ReadSequence();
                            string extOid = extension.ReadObjectIdentifier();
                            if (extension.HasData && extension.PeekTag() == Asn1Tag.Boolean)
                            {
                                extension.ReadBoolean();
                            }

                            byte[] value = extension.ReadOctetString();
                            if (extOid == oid)
                            {
                                return value;
                            }
                        }
                    }
                    else
                    {
                        tbs.ReadEncodedValue();
                    }
                }
            }
            catch
            {
                // Malformed input -> treat as absent.
            }

            return null;
        }

        private static string GetSctHashName(byte hash) => hash switch
        {
            0 => "none",
            1 => "md5",
            2 => "sha1",
            3 => "sha224",
            4 => "sha256",
            5 => "sha384",
            6 => "sha512",
            _ => $"unknown({hash})"
        };

        private static string GetSctSignatureName(byte signature) => signature switch
        {
            0 => "anonymous",
            1 => "rsa",
            2 => "dsa",
            3 => "ecdsa",
            _ => $"unknown({signature})"
        };
    }
}
