using System;
using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace probe.Core.Data
{
    /// <summary>Security grade of a TLS cipher suite, following testssl.sh-style rating conventions.</summary>
    public enum CipherSuiteGrade
    {
        /// <summary>Forward secrecy + AEAD (modern).</summary>
        Secure,
        /// <summary>Usable but not modern (CBC, or static-RSA AEAD without forward secrecy).</summary>
        Legacy,
        /// <summary>Known weaknesses (3DES/SWEET32, SHA-1, etc.).</summary>
        Weak,
        /// <summary>Broken (RC4, export, NULL, anonymous).</summary>
        Insecure
    }

    /// <summary>Metadata for a single TLS cipher suite, sourced from the IANA TLS Parameters registry.</summary>
    public sealed class CipherSuiteInfo
    {
        public ushort Value { get; init; }
        public string IanaName { get; init; } = string.Empty;
        [JsonPropertyName("OpenSslName")]
        public string LibraryCipherSuiteName { get; init; } = string.Empty;
        public string KeyExchange { get; init; } = string.Empty;
        public string Authentication { get; init; } = string.Empty;
        public string Encryption { get; init; } = string.Empty;
        public string Mac { get; init; } = string.Empty;
        public bool IsPfs { get; init; }
        public bool IsAead { get; init; }
        public bool IsTls13 { get; init; }
        public CipherSuiteGrade Grade { get; init; }
    }

    /// <summary>
    /// A curated registry of TLS cipher suites (ID, IANA/OpenSSL names, KEX/Auth/Cipher/MAC, PFS/AEAD
    /// flags, and a security grade). Covers the suites the library offers/sweeps plus the classic weak
    /// suites. Sourced from the IANA "TLS Cipher Suites" registry and OpenSSL cipher naming; grades
    /// follow testssl.sh conventions. A full IANA CSV auto-generation pass is a possible follow-up.
    /// </summary>
    public static class CipherSuiteRegistry
    {
        private static readonly IReadOnlyDictionary<ushort, CipherSuiteInfo> Suites = Build();

        public static CipherSuiteInfo? Get(ushort value) => Suites.TryGetValue(value, out CipherSuiteInfo? info) ? info : null;

        /// <summary>IANA name for a suite, falling back to the engine's raw-name mapping for unknown IDs.</summary>
        public static string GetName(ushort value) => Get(value)?.IanaName ?? TlsEngine.GetCipherSuiteName(value);

        public static CipherSuiteGrade? GetGrade(ushort value) => Get(value)?.Grade;

        /// <summary>True when the suite is graded Weak or Insecure.</summary>
        public static bool IsWeak(ushort value) => Get(value)?.Grade is CipherSuiteGrade.Weak or CipherSuiteGrade.Insecure;

        private static IReadOnlyDictionary<ushort, CipherSuiteInfo> Build()
        {
            var map = new Dictionary<ushort, CipherSuiteInfo>();

            void Add(ushort value, string iana, string libraryCipherSuiteName, string kex, string auth, string enc, string mac, bool pfs, bool aead, CipherSuiteGrade grade, bool tls13 = false) =>
                map[value] = new CipherSuiteInfo
                {
                    Value = value,
                    IanaName = iana,
                    LibraryCipherSuiteName = libraryCipherSuiteName,
                    KeyExchange = kex,
                    Authentication = auth,
                    Encryption = enc,
                    Mac = mac,
                    IsPfs = pfs,
                    IsAead = aead,
                    IsTls13 = tls13,
                    Grade = grade
                };

            // TLS 1.3 (AEAD, forward secrecy, no separate key-exchange/auth in the suite name).
            Add(0x1301, "TLS_AES_128_GCM_SHA256", "TLS_AES_128_GCM_SHA256", "ECDHE", "any", "AES-128-GCM", "SHA256", true, true, CipherSuiteGrade.Secure, tls13: true);
            Add(0x1302, "TLS_AES_256_GCM_SHA384", "TLS_AES_256_GCM_SHA384", "ECDHE", "any", "AES-256-GCM", "SHA384", true, true, CipherSuiteGrade.Secure, tls13: true);
            Add(0x1303, "TLS_CHACHA20_POLY1305_SHA256", "TLS_CHACHA20_POLY1305_SHA256", "ECDHE", "any", "CHACHA20-POLY1305", "SHA256", true, true, CipherSuiteGrade.Secure, tls13: true);

            // TLS 1.2 AEAD with forward secrecy.
            Add(0xC02B, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE", "ECDSA", "AES-128-GCM", "SHA256", true, true, CipherSuiteGrade.Secure);
            Add(0xC02C, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "ECDHE-ECDSA-AES256-GCM-SHA384", "ECDHE", "ECDSA", "AES-256-GCM", "SHA384", true, true, CipherSuiteGrade.Secure);
            Add(0xC02F, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "ECDHE-RSA-AES128-GCM-SHA256", "ECDHE", "RSA", "AES-128-GCM", "SHA256", true, true, CipherSuiteGrade.Secure);
            Add(0xC030, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "ECDHE-RSA-AES256-GCM-SHA384", "ECDHE", "RSA", "AES-256-GCM", "SHA384", true, true, CipherSuiteGrade.Secure);
            Add(0xCCA8, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", "ECDHE-RSA-CHACHA20-POLY1305", "ECDHE", "RSA", "CHACHA20-POLY1305", "SHA256", true, true, CipherSuiteGrade.Secure);
            Add(0xCCA9, "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", "ECDHE-ECDSA-CHACHA20-POLY1305", "ECDHE", "ECDSA", "CHACHA20-POLY1305", "SHA256", true, true, CipherSuiteGrade.Secure);
            Add(0x009E, "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", "DHE-RSA-AES128-GCM-SHA256", "DHE", "RSA", "AES-128-GCM", "SHA256", true, true, CipherSuiteGrade.Secure);
            Add(0x009F, "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", "DHE-RSA-AES256-GCM-SHA384", "DHE", "RSA", "AES-256-GCM", "SHA384", true, true, CipherSuiteGrade.Secure);

            // TLS 1.2 AEAD without forward secrecy (static RSA).
            Add(0x009C, "TLS_RSA_WITH_AES_128_GCM_SHA256", "AES128-GCM-SHA256", "RSA", "RSA", "AES-128-GCM", "SHA256", false, true, CipherSuiteGrade.Legacy);
            Add(0x009D, "TLS_RSA_WITH_AES_256_GCM_SHA384", "AES256-GCM-SHA384", "RSA", "RSA", "AES-256-GCM", "SHA384", false, true, CipherSuiteGrade.Legacy);

            // TLS 1.2 CBC with forward secrecy (legacy but not broken).
            Add(0xC013, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", "ECDHE-RSA-AES128-SHA", "ECDHE", "RSA", "AES-128-CBC", "SHA1", true, false, CipherSuiteGrade.Legacy);
            Add(0xC014, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", "ECDHE-RSA-AES256-SHA", "ECDHE", "RSA", "AES-256-CBC", "SHA1", true, false, CipherSuiteGrade.Legacy);
            Add(0xC009, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", "ECDHE-ECDSA-AES128-SHA", "ECDHE", "ECDSA", "AES-128-CBC", "SHA1", true, false, CipherSuiteGrade.Legacy);
            Add(0xC00A, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", "ECDHE-ECDSA-AES256-SHA", "ECDHE", "ECDSA", "AES-256-CBC", "SHA1", true, false, CipherSuiteGrade.Legacy);
            Add(0x0033, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA", "DHE-RSA-AES128-SHA", "DHE", "RSA", "AES-128-CBC", "SHA1", true, false, CipherSuiteGrade.Legacy);
            Add(0x0039, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA", "DHE-RSA-AES256-SHA", "DHE", "RSA", "AES-256-CBC", "SHA1", true, false, CipherSuiteGrade.Legacy);

            // TLS 1.2 CBC without forward secrecy (static RSA).
            Add(0x002F, "TLS_RSA_WITH_AES_128_CBC_SHA", "AES128-SHA", "RSA", "RSA", "AES-128-CBC", "SHA1", false, false, CipherSuiteGrade.Legacy);
            Add(0x0035, "TLS_RSA_WITH_AES_256_CBC_SHA", "AES256-SHA", "RSA", "RSA", "AES-256-CBC", "SHA1", false, false, CipherSuiteGrade.Legacy);

            // 3DES (SWEET32, CVE-2016-2183).
            Add(0x000A, "TLS_RSA_WITH_3DES_EDE_CBC_SHA", "DES-CBC3-SHA", "RSA", "RSA", "3DES-CBC", "SHA1", false, false, CipherSuiteGrade.Weak);
            Add(0x001B, "TLS_DH_anon_WITH_3DES_EDE_CBC_SHA", "ADH-DES-CBC3-SHA", "DH", "anon", "3DES-CBC", "SHA1", false, false, CipherSuiteGrade.Insecure);

            // RC4 (CVE-2013-2566 / CVE-2015-2808).
            Add(0x0005, "TLS_RSA_WITH_RC4_128_SHA", "RC4-SHA", "RSA", "RSA", "RC4-128", "SHA1", false, false, CipherSuiteGrade.Insecure);
            Add(0x0004, "TLS_RSA_WITH_RC4_128_MD5", "RC4-MD5", "RSA", "RSA", "RC4-128", "MD5", false, false, CipherSuiteGrade.Insecure);
            Add(0x0018, "TLS_DH_anon_WITH_RC4_128_MD5", "ADH-RC4-MD5", "DH", "anon", "RC4-128", "MD5", false, false, CipherSuiteGrade.Insecure);

            // Export-grade (FREAK CVE-2015-0204, Logjam CVE-2015-4000).
            Add(0x0003, "TLS_RSA_EXPORT_WITH_RC4_40_MD5", "EXP-RC4-MD5", "RSA-EXPORT", "RSA", "RC4-40", "MD5", false, false, CipherSuiteGrade.Insecure);
            Add(0x0008, "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA", "EXP-DES-CBC-SHA", "RSA-EXPORT", "RSA", "DES-40-CBC", "SHA1", false, false, CipherSuiteGrade.Insecure);
            Add(0x0014, "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA", "EXP-EDH-DES-CBC-SHA", "DHE-EXPORT", "RSA", "DES-40-CBC", "SHA1", true, false, CipherSuiteGrade.Insecure);
            Add(0x0017, "TLS_DH_anon_EXPORT_WITH_RC4_40_MD5", "EXP-ADH-RC4-MD5", "DH-EXPORT", "anon", "RC4-40", "MD5", false, false, CipherSuiteGrade.Insecure);

            // NULL encryption (no confidentiality).
            Add(0x0000, "TLS_NULL_WITH_NULL_NULL", "NULL-NULL", "RSA", "RSA", "NULL", "NULL", false, false, CipherSuiteGrade.Insecure);

            return map;
        }
    }
}
