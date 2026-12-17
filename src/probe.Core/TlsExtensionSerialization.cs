using System;
using System.Collections.Generic;
using System.Linq;

namespace probe.Core
{
    public sealed class TlsExtensionSerializationContext
    {
        public required TlsProfile Profile { get; init; }
        public required string SanitizedSni { get; init; }
        public ushort GreaseValue { get; init; }
        public int PaddingSize { get; init; }
        public required TlsKeyShareMaterial KeyShareMaterial { get; init; }
    }

    public interface ITlsExtensionSerializer
    {
        ushort ExtensionType { get; }
        bool ShouldSerialize(TlsProfile profile, TlsExtensionSerializationContext context);
        TlsExtension Serialize(TlsProfile profile, TlsExtensionSerializationContext context);
    }

    internal sealed class FixedPayloadExtensionSerializer : ITlsExtensionSerializer
    {
        private readonly TlsExtension _extension;

        public FixedPayloadExtensionSerializer(TlsExtension extension)
        {
            _extension = new TlsExtension
            {
                Type = extension.Type,
                Data = extension.Data is null ? Array.Empty<byte>() : extension.Data.ToArray()
            };
        }

        public ushort ExtensionType => _extension.Type;

        public bool ShouldSerialize(TlsProfile profile, TlsExtensionSerializationContext context) => true;

        public TlsExtension Serialize(TlsProfile profile, TlsExtensionSerializationContext context) => new()
        {
            Type = _extension.Type,
            Data = _extension.Data.ToArray()
        };
    }

    internal sealed class GreaseExtensionSerializer : ITlsExtensionSerializer
    {
        public ushort ExtensionType => 0x0A0A;

        public bool ShouldSerialize(TlsProfile profile, TlsExtensionSerializationContext context) => profile.EnableGrease;

        public TlsExtension Serialize(TlsProfile profile, TlsExtensionSerializationContext context) =>
            TlsEngine.CreateEmptyGreaseExtension(context.GreaseValue);
    }

    internal sealed class SniExtensionSerializer : ITlsExtensionSerializer
    {
        public ushort ExtensionType => 0x0000;

        public bool ShouldSerialize(TlsProfile profile, TlsExtensionSerializationContext context) =>
            !string.IsNullOrEmpty(context.SanitizedSni);

        public TlsExtension Serialize(TlsProfile profile, TlsExtensionSerializationContext context) =>
            TlsEngine.CreateSniExtension(context.SanitizedSni);
    }

    internal sealed class SupportedVersionsExtensionSerializer : ITlsExtensionSerializer
    {
        public ushort ExtensionType => 0x002b;

        public bool ShouldSerialize(TlsProfile profile, TlsExtensionSerializationContext context) =>
            profile.SupportedVersions.Length > 0;

        public TlsExtension Serialize(TlsProfile profile, TlsExtensionSerializationContext context)
        {
            var versions = new List<ushort>();
            if (profile.EnableGrease)
            {
                versions.Add(context.GreaseValue);
            }

            versions.AddRange(profile.SupportedVersions);
            return TlsEngine.CreateSupportedVersionsExtension(versions.ToArray());
        }
    }

    internal sealed class SupportedGroupsExtensionSerializer : ITlsExtensionSerializer
    {
        public ushort ExtensionType => 0x000a;

        public bool ShouldSerialize(TlsProfile profile, TlsExtensionSerializationContext context) =>
            profile.SupportedGroups.Length > 0;

        public TlsExtension Serialize(TlsProfile profile, TlsExtensionSerializationContext context)
        {
            var groups = new List<ushort>();
            if (profile.EnableGrease)
            {
                groups.Add(context.GreaseValue);
            }

            groups.AddRange(profile.SupportedGroups);
            return TlsEngine.CreateSupportedGroupsExtension(groups.ToArray());
        }
    }

    internal sealed class SignatureAlgorithmsExtensionSerializer : ITlsExtensionSerializer
    {
        public ushort ExtensionType => 0x000d;

        public bool ShouldSerialize(TlsProfile profile, TlsExtensionSerializationContext context) =>
            profile.SignatureAlgorithms.Length > 0;

        public TlsExtension Serialize(TlsProfile profile, TlsExtensionSerializationContext context) =>
            TlsEngine.CreateSignatureAlgorithmsExtension(profile.SignatureAlgorithms);
    }

    internal sealed class AlpnExtensionSerializer : ITlsExtensionSerializer
    {
        public ushort ExtensionType => 0x0010;

        public bool ShouldSerialize(TlsProfile profile, TlsExtensionSerializationContext context) =>
            profile.Alpn.Length > 0;

        public TlsExtension Serialize(TlsProfile profile, TlsExtensionSerializationContext context) =>
            TlsEngine.CreateAlpnExtension(profile.Alpn);
    }

    internal sealed class KeyShareExtensionSerializer : ITlsExtensionSerializer
    {
        public ushort ExtensionType => 0x0033;

        public bool ShouldSerialize(TlsProfile profile, TlsExtensionSerializationContext context) =>
            context.KeyShareMaterial.Entries.Count > 0;

        public TlsExtension Serialize(TlsProfile profile, TlsExtensionSerializationContext context) =>
            TlsEngine.CreateKeyShareExtension(context.KeyShareMaterial.Entries.ToArray());
    }

    internal sealed class PskKeyExchangeModesExtensionSerializer : ITlsExtensionSerializer
    {
        public ushort ExtensionType => 0x002d;

        public bool ShouldSerialize(TlsProfile profile, TlsExtensionSerializationContext context) => true;

        public TlsExtension Serialize(TlsProfile profile, TlsExtensionSerializationContext context) =>
            TlsEngine.CreatePskKeyExchangeModesExtension(new byte[] { 1 });
    }

    internal sealed class EcPointFormatsExtensionSerializer : ITlsExtensionSerializer
    {
        public ushort ExtensionType => 0x000b;

        public bool ShouldSerialize(TlsProfile profile, TlsExtensionSerializationContext context) => true;

        public TlsExtension Serialize(TlsProfile profile, TlsExtensionSerializationContext context) =>
            TlsEngine.CreateEcPointFormatsExtension();
    }

    internal sealed class StatusRequestExtensionSerializer : ITlsExtensionSerializer
    {
        public ushort ExtensionType => 0x0005;

        public bool ShouldSerialize(TlsProfile profile, TlsExtensionSerializationContext context) => true;

        public TlsExtension Serialize(TlsProfile profile, TlsExtensionSerializationContext context) =>
            TlsEngine.CreateStatusRequestExtension();
    }

    internal sealed class PaddingExtensionSerializer : ITlsExtensionSerializer
    {
        public ushort ExtensionType => 0x0015;

        public bool ShouldSerialize(TlsProfile profile, TlsExtensionSerializationContext context) => context.PaddingSize > 0;

        public TlsExtension Serialize(TlsProfile profile, TlsExtensionSerializationContext context) =>
            TlsEngine.CreatePaddingExtension(context.PaddingSize);
    }
}
