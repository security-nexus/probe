using System;
using System.Net;

namespace probe.Core.RawIp
{
    /// <summary>A minimal IPv6 header (RFC 8200, 40 bytes, no extension headers), used for IPv6-in-IPv4 encapsulation.</summary>
    public sealed class Ipv6Header
    {
        public const int HeaderLength = 40;

        public byte TrafficClass { get; set; }
        public uint FlowLabel { get; set; }
        public byte NextHeader { get; set; }
        public byte HopLimit { get; set; } = 64;
        public IPAddress Source { get; set; } = IPAddress.IPv6Loopback;
        public IPAddress Destination { get; set; } = IPAddress.IPv6Loopback;

        public byte[] Build(ReadOnlySpan<byte> payload)
        {
            byte[] src = Source.GetAddressBytes();
            byte[] dst = Destination.GetAddressBytes();
            if (src.Length != 16 || dst.Length != 16)
            {
                throw new ArgumentException("IPv6 header requires 16-byte IPv6 addresses.");
            }

            var packet = new byte[HeaderLength + payload.Length];
            packet[0] = (byte)(0x60 | (TrafficClass >> 4));
            packet[1] = (byte)(((TrafficClass & 0x0F) << 4) | (int)((FlowLabel >> 16) & 0x0F));
            packet[2] = (byte)(FlowLabel >> 8);
            packet[3] = (byte)FlowLabel;
            packet[4] = (byte)(payload.Length >> 8);
            packet[5] = (byte)payload.Length;
            packet[6] = NextHeader;
            packet[7] = HopLimit;
            src.CopyTo(packet, 8);
            dst.CopyTo(packet, 24);
            payload.CopyTo(packet.AsSpan(HeaderLength));
            return packet;
        }

        public static Ipv6Header Parse(ReadOnlySpan<byte> packet)
        {
            if (packet.Length < HeaderLength || (packet[0] >> 4) != 6)
            {
                throw new ArgumentException("Not a valid IPv6 packet.");
            }

            return new Ipv6Header
            {
                TrafficClass = (byte)(((packet[0] & 0x0F) << 4) | (packet[1] >> 4)),
                FlowLabel = (uint)(((packet[1] & 0x0F) << 16) | (packet[2] << 8) | packet[3]),
                NextHeader = packet[6],
                HopLimit = packet[7],
                Source = new IPAddress(packet.Slice(8, 16)),
                Destination = new IPAddress(packet.Slice(24, 16))
            };
        }
    }
}
