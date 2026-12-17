using System;
using System.Net;

namespace probe.Core.RawIp
{
    /// <summary>A TCP header (RFC 793, 20 bytes, no options) with pseudo-header checksum computation.</summary>
    public sealed class TcpHeader
    {
        public const int HeaderLength = 20;

        public ushort SourcePort { get; set; }
        public ushort DestinationPort { get; set; }
        public uint SequenceNumber { get; set; }
        public uint AcknowledgmentNumber { get; set; }
        public bool Fin { get; set; }
        public bool Syn { get; set; }
        public bool Rst { get; set; }
        public bool Psh { get; set; }
        public bool Ack { get; set; }
        public bool Urg { get; set; }
        public ushort WindowSize { get; set; } = 65535;
        public ushort UrgentPointer { get; set; }

        public byte DataOffsetAndReserved { get; set; } = 0x50; // data offset 5 (20 bytes), reserved bits zero

        public byte[] Build(IPAddress source, IPAddress destination, ReadOnlySpan<byte> payload)
        {
            byte[] src = source.GetAddressBytes();
            byte[] dst = destination.GetAddressBytes();
            if (src.Length != 4 || dst.Length != 4)
            {
                throw new ArgumentException("TCP checksum requires 4-byte IPv4 addresses.");
            }

            int segmentLength = HeaderLength + payload.Length;
            var segment = new byte[segmentLength];
            segment[0] = (byte)(SourcePort >> 8);
            segment[1] = (byte)SourcePort;
            segment[2] = (byte)(DestinationPort >> 8);
            segment[3] = (byte)DestinationPort;
            WriteUInt32(segment, 4, SequenceNumber);
            WriteUInt32(segment, 8, AcknowledgmentNumber);
            segment[12] = DataOffsetAndReserved;
            byte flags = (byte)((Fin ? 0x01 : 0) | (Syn ? 0x02 : 0) | (Rst ? 0x04 : 0) | (Psh ? 0x08 : 0) | (Ack ? 0x10 : 0) | (Urg ? 0x20 : 0));
            segment[13] = flags;
            segment[14] = (byte)(WindowSize >> 8);
            segment[15] = (byte)WindowSize;
            // bytes 16-17 are the checksum field (left zero while the checksum is computed).
            segment[18] = (byte)(UrgentPointer >> 8);
            segment[19] = (byte)UrgentPointer;
            payload.CopyTo(segment.AsSpan(HeaderLength));

            // Pseudo-header (RFC 793): source + destination + zero + protocol(6) + TCP length.
            ushort checksum = ComputePseudoHeaderChecksum(src, dst, IpProtocolNumbers.Tcp, segment);
            segment[16] = (byte)(checksum >> 8);
            segment[17] = (byte)checksum;
            return segment;
        }

        public static TcpHeader Parse(ReadOnlySpan<byte> segment)
        {
            if (segment.Length < HeaderLength)
            {
                throw new ArgumentException("TCP segment is shorter than 20 bytes.");
            }

            byte flags = segment[13];
            return new TcpHeader
            {
                SourcePort = (ushort)((segment[0] << 8) | segment[1]),
                DestinationPort = (ushort)((segment[2] << 8) | segment[3]),
                SequenceNumber = ReadUInt32(segment, 4),
                AcknowledgmentNumber = ReadUInt32(segment, 8),
                DataOffsetAndReserved = segment[12],
                Fin = (flags & 0x01) != 0,
                Syn = (flags & 0x02) != 0,
                Rst = (flags & 0x04) != 0,
                Psh = (flags & 0x08) != 0,
                Ack = (flags & 0x10) != 0,
                Urg = (flags & 0x20) != 0,
                WindowSize = (ushort)((segment[14] << 8) | segment[15]),
                UrgentPointer = (ushort)((segment[18] << 8) | segment[19])
            };
        }

        internal static ushort ComputePseudoHeaderChecksum(ReadOnlySpan<byte> source, ReadOnlySpan<byte> destination,
            byte protocol, ReadOnlySpan<byte> segment)
        {
            int length = 12 + segment.Length;
            Span<byte> pseudo = length <= 512 ? stackalloc byte[length] : new byte[length];
            source.CopyTo(pseudo);
            destination.CopyTo(pseudo.Slice(4));
            pseudo[8] = 0;
            pseudo[9] = protocol;
            pseudo[10] = (byte)(segment.Length >> 8);
            pseudo[11] = (byte)segment.Length;
            segment.CopyTo(pseudo.Slice(12));
            return Checksum.InternetChecksum(pseudo);
        }

        private static void WriteUInt32(byte[] buffer, int offset, uint value)
        {
            buffer[offset] = (byte)(value >> 24);
            buffer[offset + 1] = (byte)(value >> 16);
            buffer[offset + 2] = (byte)(value >> 8);
            buffer[offset + 3] = (byte)value;
        }

        private static uint ReadUInt32(ReadOnlySpan<byte> buffer, int offset) =>
            ((uint)buffer[offset] << 24) | ((uint)buffer[offset + 1] << 16) | ((uint)buffer[offset + 2] << 8) | buffer[offset + 3];
    }
}
