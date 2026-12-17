using System;
using System.Net;

namespace probe.Core.RawIp
{
    /// <summary>A UDP header (RFC 768, 8 bytes) with pseudo-header checksum computation.</summary>
    public sealed class UdpHeader
    {
        public const int HeaderLength = 8;

        public ushort SourcePort { get; set; }
        public ushort DestinationPort { get; set; }

        public byte[] Build(IPAddress source, IPAddress destination, ReadOnlySpan<byte> payload)
        {
            byte[] src = source.GetAddressBytes();
            byte[] dst = destination.GetAddressBytes();
            if (src.Length != 4 || dst.Length != 4)
            {
                throw new ArgumentException("UDP checksum requires 4-byte IPv4 addresses.");
            }

            int datagramLength = HeaderLength + payload.Length;
            var datagram = new byte[datagramLength];
            datagram[0] = (byte)(SourcePort >> 8);
            datagram[1] = (byte)SourcePort;
            datagram[2] = (byte)(DestinationPort >> 8);
            datagram[3] = (byte)DestinationPort;
            datagram[4] = (byte)(datagramLength >> 8);
            datagram[5] = (byte)datagramLength;
            payload.CopyTo(datagram.AsSpan(HeaderLength));

            ushort checksum = TcpHeader.ComputePseudoHeaderChecksum(src, dst, IpProtocolNumbers.Udp, datagram);
            datagram[6] = (byte)(checksum >> 8);
            datagram[7] = (byte)checksum;
            return datagram;
        }

        public static UdpHeader Parse(ReadOnlySpan<byte> datagram)
        {
            if (datagram.Length < HeaderLength)
            {
                throw new ArgumentException("UDP datagram is shorter than 8 bytes.");
            }

            return new UdpHeader
            {
                SourcePort = (ushort)((datagram[0] << 8) | datagram[1]),
                DestinationPort = (ushort)((datagram[2] << 8) | datagram[3])
            };
        }
    }
}
