using System;
using System.Net;

namespace probe.Core.RawIp
{
    /// <summary>
    /// An IPv4 header (RFC 791, 20 bytes, no options). Build/parse with header-checksum computation.
    /// Used as the outer header by the raw-socket sender and by the encapsulation/fuzzing checkers.
    /// </summary>
    public sealed class Ipv4Header
    {
        public const int HeaderLength = 20;

        /// <summary>DSCP + ECN (the legacy TOS byte).</summary>
        public byte DscpEcn { get; set; }
        public ushort Identification { get; set; }
        public bool DontFragment { get; set; }
        public bool MoreFragments { get; set; }
        /// <summary>Fragment offset in 8-byte units (13 bits).</summary>
        public ushort FragmentOffset { get; set; }
        public byte Ttl { get; set; } = 64;
        public byte Protocol { get; set; }
        public IPAddress Source { get; set; } = IPAddress.Any;
        public IPAddress Destination { get; set; } = IPAddress.Any;

        /// <summary>Total packet length (header + payload).</summary>
        public int TotalLength => HeaderLength + PayloadLength;
        public int PayloadLength { get; set; }
        public ushort HeaderChecksum { get; set; }

        /// <summary>Serializes the header and computes the header checksum. Payload is written after the 20-byte header.</summary>
        public byte[] Build(ReadOnlySpan<byte> payload)
        {
            PayloadLength = payload.Length;
            byte[] src = Source.GetAddressBytes();
            byte[] dst = Destination.GetAddressBytes();
            if (src.Length != 4 || dst.Length != 4)
            {
                throw new ArgumentException("IPv4 header requires 4-byte IPv4 addresses.");
            }

            var packet = new byte[HeaderLength + payload.Length];
            packet[0] = 0x45; // version 4, IHL 5
            packet[1] = DscpEcn;
            packet[2] = (byte)(TotalLength >> 8);
            packet[3] = (byte)TotalLength;
            packet[4] = (byte)(Identification >> 8);
            packet[5] = (byte)Identification;
            int flagsAndFragment = (DontFragment ? 0x4000 : 0) | (MoreFragments ? 0x2000 : 0) | (FragmentOffset & 0x1FFF);
            packet[6] = (byte)(flagsAndFragment >> 8);
            packet[7] = (byte)flagsAndFragment;
            packet[8] = Ttl;
            packet[9] = Protocol;
            src.CopyTo(packet, 12);
            dst.CopyTo(packet, 16);
            payload.CopyTo(packet.AsSpan(HeaderLength));

            ushort checksum = Checksum.InternetChecksum(packet.AsSpan(0, HeaderLength));
            packet[10] = (byte)(checksum >> 8);
            packet[11] = (byte)checksum;
            HeaderChecksum = checksum;
            return packet;
        }

        /// <summary>Parses an IPv4 header from the start of <paramref name="packet"/>.</summary>
        public static Ipv4Header Parse(ReadOnlySpan<byte> packet)
        {
            if (packet.Length < HeaderLength || (packet[0] >> 4) != 4)
            {
                throw new ArgumentException("Not a valid IPv4 packet.");
            }

            int ihl = packet[0] & 0x0F;
            int headerLength = ihl * 4;
            if (headerLength > packet.Length)
            {
                throw new ArgumentException("IPv4 header length exceeds the packet.");
            }

            int totalLength = (packet[2] << 8) | packet[3];
            int flagsAndFragment = (packet[6] << 8) | packet[7];
            return new Ipv4Header
            {
                DscpEcn = packet[1],
                Identification = (ushort)((packet[4] << 8) | packet[5]),
                DontFragment = (flagsAndFragment & 0x4000) != 0,
                MoreFragments = (flagsAndFragment & 0x2000) != 0,
                FragmentOffset = (ushort)(flagsAndFragment & 0x1FFF),
                Ttl = packet[8],
                Protocol = packet[9],
                HeaderChecksum = (ushort)((packet[10] << 8) | packet[11]),
                Source = new IPAddress(packet.Slice(12, 4)),
                Destination = new IPAddress(packet.Slice(16, 4)),
                PayloadLength = totalLength - headerLength
            };
        }
    }
}
