using System;

namespace probe.Core.RawIp
{
    /// <summary>An Ethernet II frame (RFC 894): 6-byte destination MAC, 6-byte source MAC, 2-byte EtherType, payload.</summary>
    public sealed class EthernetFrame
    {
        public const int HeaderLength = 14;
        public const ushort EtherTypeIpv4 = 0x0800;
        public const ushort EtherTypeIpv6 = 0x86DD;

        public byte[] DestinationMac { get; set; } = new byte[6];
        public byte[] SourceMac { get; set; } = new byte[6];
        public ushort EtherType { get; set; } = EtherTypeIpv4;

        public byte[] Build(ReadOnlySpan<byte> payload)
        {
            if (DestinationMac.Length != 6 || SourceMac.Length != 6)
            {
                throw new ArgumentException("Ethernet MAC addresses must be 6 bytes.");
            }

            var frame = new byte[HeaderLength + payload.Length];
            DestinationMac.CopyTo(frame, 0);
            SourceMac.CopyTo(frame, 6);
            frame[12] = (byte)(EtherType >> 8);
            frame[13] = (byte)EtherType;
            payload.CopyTo(frame.AsSpan(HeaderLength));
            return frame;
        }

        public static EthernetFrame Parse(ReadOnlySpan<byte> frame)
        {
            if (frame.Length < HeaderLength)
            {
                throw new ArgumentException("Ethernet frame is shorter than 14 bytes.");
            }

            return new EthernetFrame
            {
                DestinationMac = frame.Slice(0, 6).ToArray(),
                SourceMac = frame.Slice(6, 6).ToArray(),
                EtherType = (ushort)((frame[12] << 8) | frame[13])
            };
        }
    }
}
