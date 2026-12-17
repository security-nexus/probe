using System;

namespace probe.Core
{
    public enum TlsProfileExtensionMode
    {
        ReplaceExisting = 0,
        AppendAdditional = 1
    }

    public class TlsProfileCustomExtension
    {
        public ushort Type { get; set; }
        public byte[] Data { get; set; } = Array.Empty<byte>();
        public TlsProfileExtensionMode Mode { get; set; } = TlsProfileExtensionMode.ReplaceExisting;
    }

    public class TlsProfile
    {
        public string Name { get; set; } = string.Empty;
        public ushort[] CipherSuites { get; set; } = Array.Empty<ushort>();
        public ushort[] SupportedVersions { get; set; } = Array.Empty<ushort>();
        public ushort[] SupportedGroups { get; set; } = Array.Empty<ushort>();
        public ushort[] SignatureAlgorithms { get; set; } = Array.Empty<ushort>();
        public string[] Alpn { get; set; } = Array.Empty<string>();
        public bool EnableGrease { get; set; }
        public int PaddingTargetSize { get; set; }
        public string? Sni { get; set; }
        public ushort[] ExtensionOrder { get; set; } = Array.Empty<ushort>();
        public TlsExtension[] CustomExtensions { get; set; } = Array.Empty<TlsExtension>();
        public TlsProfileCustomExtension[] CustomExtensionEntries { get; set; } = Array.Empty<TlsProfileCustomExtension>();

        /// <summary>
        /// When set (32 bytes), this value is used as the ClientHello random instead of a fresh
        /// random. Required for a HelloRetryRequest continuation, whose second ClientHello must
        /// reuse the first ClientHello's random.
        /// </summary>
        public byte[]? ClientRandom { get; set; }

        /// <summary>
        /// When set, this value is used as the ClientHello legacy_session_id instead of a fresh
        /// 32-byte value. A HelloRetryRequest continuation echoes the HRR's session id echo here.
        /// </summary>
        public byte[]? SessionId { get; set; }

        /// <summary>
        /// When set, these named groups are offered in the key_share extension (instead of the
        /// default set derived from SupportedGroups). A HelloRetryRequest continuation supplies
        /// exactly the one group the server requested.
        /// </summary>
        public ushort[]? KeyShareGroups { get; set; }

        /// <summary>
        /// The ClientHello legacy_version field (defaults to TLS 1.2 = 0x0303). Lowered for
        /// version-downgrade / POODLE / BEAST probing.
        /// </summary>
        public ushort LegacyVersion { get; set; } = 0x0303;

        /// <summary>
        /// Compression methods offered in the ClientHello (0 = null, 1 = DEFLATE). Defaults to
        /// null only. Offering DEFLATE probes for the CRIME attack surface.
        /// </summary>
        public byte[] CompressionMethods { get; set; } = new byte[] { 0x00 };

        /// <summary>Returns a shallow copy; array fields are shared but the override fields may be replaced independently.</summary>
        public TlsProfile Clone() => new()
        {
            Name = Name,
            CipherSuites = CipherSuites,
            SupportedVersions = SupportedVersions,
            SupportedGroups = SupportedGroups,
            SignatureAlgorithms = SignatureAlgorithms,
            Alpn = Alpn,
            EnableGrease = EnableGrease,
            PaddingTargetSize = PaddingTargetSize,
            Sni = Sni,
            ExtensionOrder = ExtensionOrder,
            CustomExtensions = CustomExtensions,
            CustomExtensionEntries = CustomExtensionEntries,
            ClientRandom = ClientRandom,
            SessionId = SessionId,
            KeyShareGroups = KeyShareGroups,
            LegacyVersion = LegacyVersion,
            CompressionMethods = CompressionMethods
        };
    }

    public static class TlsProfilePresets
    {
        public static TlsProfile CreateGreasedPaddedBrowserProfile(string? sni = null) => new()
        {
            Name = "Chrome",
            CipherSuites = [ 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0x009c, 0x009d ],
            SupportedVersions = [ 0x0304, 0x0303 ],
            SupportedGroups = [ 0x001d, 0x0017, 0x0018 ],
            SignatureAlgorithms = [ 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0601 ],
            Alpn = [ "h2", "http/1.1" ],
            EnableGrease = true,
            PaddingTargetSize = 512,
            Sni = sni,
            ExtensionOrder = [ 0x0A0A, 0x0000, 0x000a, 0x000d, 0x0010, 0x0033, 0x002d, 0x002b, 0x000b, 0x0005, 0x0015 ]
        };

        public static TlsProfile CreateUngreasedX25519FirstBrowserProfile(string? sni = null) => new()
        {
            Name = "Firefox",
            CipherSuites = [ 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0x009c, 0x009d ],
            SupportedVersions = [ 0x0304, 0x0303 ],
            SupportedGroups = [ 0x001d, 0x0017, 0x0018 ],
            SignatureAlgorithms = [ 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0601 ],
            Alpn = [ "h2", "http/1.1" ],
            EnableGrease = false,
            PaddingTargetSize = 0,
            Sni = sni,
            ExtensionOrder = [ 0x0000, 0x000a, 0x000d, 0x0010, 0x0033, 0x002d, 0x002b, 0x000b, 0x0005 ]
        };

        public static TlsProfile CreateUngreasedP256FirstBrowserProfile(string? sni = null) => new()
        {
            Name = "Safari",
            CipherSuites = [ 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0x009c, 0x009d ],
            SupportedVersions = [ 0x0304, 0x0303 ],
            SupportedGroups = [ 0x0017, 0x001d, 0x0018 ],
            SignatureAlgorithms = [ 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0601 ],
            Alpn = [ "h2", "http/1.1" ],
            EnableGrease = false,
            PaddingTargetSize = 0,
            Sni = sni,
            ExtensionOrder = [ 0x0000, 0x000a, 0x000d, 0x0010, 0x0033, 0x002d, 0x002b, 0x000b, 0x0005 ]
        };

        public static TlsProfile GetLegacy(string? sni = null) => new()
        {
            Name = "Legacy",
            CipherSuites = [ 0xc02f, 0xc030, 0xc013, 0xc014 ],
            SupportedVersions = [ 0x0303 ],
            SupportedGroups = [ 0x0017, 0x0018 ],
            SignatureAlgorithms = [ 0x0401, 0x0501 ],
            Alpn = [ "http/1.1" ],
            EnableGrease = false,
            PaddingTargetSize = 0,
            Sni = sni,
            ExtensionOrder = [ 0x0000, 0x000a, 0x000d, 0x0010, 0x000b, 0x0005 ]
        };

        public static TlsProfile CreateCommandLineClientProfile(string? sni = null) => new()
        {
            Name = "curl",
            CipherSuites = [ 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a, 0xc009, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035 ],
            SupportedVersions = [ 0x0304, 0x0303 ],
            SupportedGroups = [ 0x001d, 0x0017, 0x0018, 0x0019 ],
            SignatureAlgorithms = [ 0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0201 ],
            Alpn = [],
            EnableGrease = false,
            PaddingTargetSize = 0,
            Sni = sni,
            ExtensionOrder = [ 0x0000, 0x000a, 0x000b, 0x000d, 0x002b, 0x0033, 0x002d, 0x0005 ]
        };

        public static TlsProfile CreateCompiledRuntimeClientProfile(string? sni = null) => new()
        {
            Name = "Go",
            CipherSuites = [ 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0x009c, 0x009d, 0x002f, 0x0035, 0x000a ],
            SupportedVersions = [ 0x0304, 0x0303 ],
            SupportedGroups = [ 0x001d, 0x0017, 0x0018, 0x0019 ],
            SignatureAlgorithms = [ 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0603, 0x0806, 0x0601, 0x0201 ],
            Alpn = [ "h2", "http/1.1" ],
            EnableGrease = false,
            PaddingTargetSize = 0,
            Sni = sni,
            ExtensionOrder = [ 0x0000, 0x000a, 0x000b, 0x000d, 0x0010, 0x002b, 0x0033, 0x002d, 0x0005 ]
        };

        public static TlsProfile CreateScriptingRuntimeClientProfile(string? sni = null) => new()
        {
            Name = "Python",
            CipherSuites = [ 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a, 0xc009, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035 ],
            SupportedVersions = [ 0x0304, 0x0303 ],
            SupportedGroups = [ 0x001d, 0x0017, 0x0018, 0x0019 ],
            SignatureAlgorithms = [ 0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0201 ],
            Alpn = [],
            EnableGrease = false,
            PaddingTargetSize = 0,
            Sni = sni,
            ExtensionOrder = [ 0x0000, 0x000a, 0x000b, 0x000d, 0x002b, 0x0033, 0x002d, 0x0005 ]
        };

        public static TlsProfile CreateManagedRuntimeClientProfile(string? sni = null) => new()
        {
            Name = "Java",
            CipherSuites = [ 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0x009c, 0x009d, 0x002f, 0x0035 ],
            SupportedVersions = [ 0x0304, 0x0303 ],
            SupportedGroups = [ 0x0017, 0x0018, 0x0019, 0x001d ],
            SignatureAlgorithms = [ 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0603, 0x0806, 0x0601, 0x0201 ],
            Alpn = [ "h2", "http/1.1" ],
            EnableGrease = false,
            PaddingTargetSize = 0,
            Sni = sni,
            ExtensionOrder = [ 0x0000, 0x000a, 0x000b, 0x000d, 0x0010, 0x002b, 0x0033, 0x002d, 0x0005 ]
        };

        public static TlsProfile CreateGreasedCompactBrowserProfile(string? sni = null) => new()
        {
            Name = "Edge",
            CipherSuites = [ 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030 ],
            SupportedVersions = [ 0x0304, 0x0303 ],
            SupportedGroups = [ 0x001d, 0x0017, 0x0018 ],
            SignatureAlgorithms = [ 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0601 ],
            Alpn = [ "h2", "http/1.1" ],
            EnableGrease = true,
            PaddingTargetSize = 0, // Edge is Chromium-based but pads less than Chrome
            Sni = sni,
            ExtensionOrder = [ 0x0A0A, 0x0000, 0x000a, 0x000d, 0x0010, 0x0033, 0x002d, 0x002b, 0x0005 ]
        };

        public static TlsProfile CreateCryptoLibraryClientProfile(string? sni = null) => new()
        {
            Name = "OpenSSL",
            CipherSuites = [ 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0x009c, 0x009d, 0xc013, 0xc014, 0x002f, 0x0035 ],
            SupportedVersions = [ 0x0304, 0x0303 ],
            SupportedGroups = [ 0x001d, 0x0017, 0x0018 ],
            SignatureAlgorithms = [ 0x0804, 0x0403, 0x0805, 0x0503, 0x0806, 0x0603, 0x0401, 0x0501, 0x0601, 0x0201 ],
            Alpn = [],
            EnableGrease = false,
            PaddingTargetSize = 0,
            Sni = sni,
            ExtensionOrder = [ 0x0000, 0x000b, 0x000a, 0x000d, 0x002b, 0x0033, 0x002d, 0x0015 ]
        };

        public static TlsProfile CreatePlatformTlsClientProfile(string? sni = null) => new()
        {
            Name = "Schannel",
            CipherSuites = [ 0x1301, 0x1302, 0xc02f, 0xc030, 0xcca8, 0xc02b, 0xc02c, 0x009c, 0x009d ],
            SupportedVersions = [ 0x0304, 0x0303 ],
            SupportedGroups = [ 0x001d, 0x0017 ],
            SignatureAlgorithms = [ 0x0804, 0x0403, 0x0601, 0x0501, 0x0401 ],
            Alpn = [ "h2", "http/1.1" ],
            EnableGrease = false,
            PaddingTargetSize = 0,
            Sni = sni,
            ExtensionOrder = [ 0x0000, 0x000a, 0x000d, 0x0010, 0x002b, 0x0033, 0x002d, 0x0005 ]
        };

        public static TlsProfile CreateMobileTlsClientProfile(string? sni = null) => new()
        {
            Name = "Android",
            CipherSuites = [ 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030 ],
            SupportedVersions = [ 0x0304, 0x0303 ],
            SupportedGroups = [ 0x001d, 0x0017 ],
            SignatureAlgorithms = [ 0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601 ],
            Alpn = [ "h2", "http/1.1" ],
            EnableGrease = false,
            PaddingTargetSize = 0,
            Sni = sni,
            ExtensionOrder = [ 0x0000, 0x000a, 0x000d, 0x0010, 0x0033, 0x002b, 0x002d, 0x0005 ]
        };
    }
}
