using System;
using System.Collections.Generic;
using System.Formats.Asn1;
using System.Numerics;

namespace probe.Core
{
    /// <summary>Fields extracted from a stapled OCSP response (RFC 6960).</summary>
    public sealed class OcspResponseInfo
    {
        public int ResponseStatus { get; set; }
        public string ResponseStatusName { get; set; } = string.Empty;
        /// <summary>True when the response is a BasicOCSPResponse (the only OCSP response type relevant to stapling).</summary>
        public bool IsBasicResponse { get; set; }
        public string ResponderId { get; set; } = string.Empty;
        public DateTimeOffset? ProducedAt { get; set; }
        /// <summary>Leaf certificate status: "good", "revoked", "unknown", or empty when not parsed.</summary>
        public string CertStatus { get; set; } = string.Empty;
        public DateTimeOffset? RevocationTime { get; set; }
        public int RevocationReason { get; set; } = -1;
    }

    /// <summary>
    /// Minimal parser for a stapled OCSP response. Independent of <see cref="System.Security.Cryptography"/>
    /// so a captured DER blob (e.g. from a TLS CertificateStatus message) can be inspected offline.
    /// </summary>
    public static class OcspParser
    {
        private const string BasicResponseOid = "1.3.6.1.5.5.7.48.1.1";

        public static OcspResponseInfo Parse(byte[] der)
        {
            var result = new OcspResponseInfo();
            try
            {
                var root = new AsnReader(der, AsnEncodingRules.DER);
                AsnReader ocspResponse = root.ReadSequence();

                result.ResponseStatus = ReadEnumeratedInt(ocspResponse);
                result.ResponseStatusName = ResponseStatusName(result.ResponseStatus);

                if (ocspResponse.HasData)
                {
                    AsnReader responseBytes = ocspResponse.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0));
                    string responseType = responseBytes.ReadObjectIdentifier();
                    byte[] response = responseBytes.ReadOctetString();
                    if (responseType == BasicResponseOid)
                    {
                        result.IsBasicResponse = true;
                        ParseBasicResponse(response, result);
                    }
                }
            }
            catch (Exception)
            {
                // Malformed input -> leave fields at their defaults.
            }

            return result;
        }

        private static void ParseBasicResponse(byte[] der, OcspResponseInfo result)
        {
            var root = new AsnReader(der, AsnEncodingRules.DER);
            AsnReader basic = root.ReadSequence();
            AsnReader tbs = basic.ReadSequence();

            // version [0] EXPLICIT (optional)
            if (tbs.HasData && tbs.PeekTag().HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 0)))
            {
                tbs.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0));
            }

            // responderID: byName [1] or byKey [2].
            Asn1Tag responderTag = tbs.PeekTag();
            if (responderTag.HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 2)))
            {
                result.ResponderId = Convert.ToHexString(tbs.ReadOctetString(new Asn1Tag(TagClass.ContextSpecific, 2)));
            }
            else if (responderTag.HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 1)))
            {
                AsnReader name = tbs.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 1));
                result.ResponderId = ReadName(name);
            }
            else
            {
                tbs.ReadEncodedValue();
            }

            result.ProducedAt = tbs.ReadGeneralizedTime();

            // responses: SEQUENCE OF SingleResponse — only the first (the leaf) is examined.
            AsnReader responses = tbs.ReadSequence();
            while (responses.HasData)
            {
                AsnReader single = responses.ReadSequence();
                single.ReadSequence(); // certID
                ReadCertStatus(single, result);
                single.ReadGeneralizedTime(); // thisUpdate
                if (single.HasData)
                {
                    single.ReadEncodedValue(); // nextUpdate / singleExtensions (optional)
                }

                break;
            }
        }

        private static void ReadCertStatus(AsnReader single, OcspResponseInfo result)
        {
            Asn1Tag tag = single.PeekTag();
            if (tag.HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 0)))
            {
                single.ReadNull(new Asn1Tag(TagClass.ContextSpecific, 0));
                result.CertStatus = "good";
            }
            else if (tag.HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 1)))
            {
                AsnReader revoked = single.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 1));
                result.CertStatus = "revoked";
                result.RevocationTime = revoked.ReadGeneralizedTime();
                if (revoked.HasData && revoked.PeekTag().HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 0)))
                {
                    AsnReader reason = revoked.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0));
                    result.RevocationReason = ReadEnumeratedInt(reason);
                }
            }
            else if (tag.HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 2)))
            {
                single.ReadNull(new Asn1Tag(TagClass.ContextSpecific, 2));
                result.CertStatus = "unknown";
            }
            else
            {
                single.ReadEncodedValue();
            }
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
                    Asn1Tag tag = atv.PeekTag();
                    string value = string.Empty;
                    if (tag.TagClass == TagClass.Universal)
                    {
                        value = tag.TagValue switch
                        {
                            (int)UniversalTagNumber.UTF8String => atv.ReadCharacterString(UniversalTagNumber.UTF8String),
                            (int)UniversalTagNumber.PrintableString => atv.ReadCharacterString(UniversalTagNumber.PrintableString),
                            (int)UniversalTagNumber.IA5String => atv.ReadCharacterString(UniversalTagNumber.IA5String),
                            _ => ReadRawString(atv)
                        };
                    }
                    else
                    {
                        atv.ReadEncodedValue();
                    }

                    if (oid == "2.5.4.3") // commonName
                    {
                        commonNames.Add(value);
                    }
                }
            }

            return string.Join(", ", commonNames);
        }

        private static string ReadRawString(AsnReader reader)
        {
            reader.ReadEncodedValue();
            return string.Empty;
        }

        /// <summary>Reads an ENUMERATED value as an int. ENUMERATED shares INTEGER's two's-complement content
        /// encoding, but <see cref="AsnReader"/> has no raw-int ENUMERATED reader, so the TLV is decoded directly.</summary>
        private static int ReadEnumeratedInt(AsnReader reader)
        {
            byte[] encoded = reader.ReadEncodedValue().ToArray();
            if (encoded.Length < 2)
            {
                return 0;
            }

            int lengthByte = encoded[1];
            int length;
            int contentOffset;
            if ((lengthByte & 0x80) == 0)
            {
                length = lengthByte;
                contentOffset = 2;
            }
            else
            {
                int count = lengthByte & 0x7F;
                length = 0;
                for (int i = 0; i < count; i++)
                {
                    length = (length << 8) | encoded[2 + i];
                }

                contentOffset = 2 + count;
            }

            var value = new BigInteger(encoded.AsSpan(contentOffset, length), isUnsigned: false, isBigEndian: true);
            return (int)value;
        }

        private static string ResponseStatusName(int status) => status switch
        {
            0 => "successful",
            1 => "malformedRequest",
            2 => "internalError",
            3 => "tryLater",
            5 => "sigRequired",
            6 => "unauthorized",
            _ => $"unknown({status})"
        };
    }
}
