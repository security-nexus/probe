using System;

namespace probe.Core.RawIp
{
    /// <summary>ICMP header (RFC 792), focused on echo request/reply used by the firewalk traceroute.</summary>
    public sealed class IcmpHeader
    {
        public const int HeaderLength = 8;

        public const byte EchoReply = 0;
        public const byte EchoRequest = 8;
        public const byte DestinationUnreachable = 3;
        public const byte TimeExceeded = 11;

        public byte Type { get; set; }
        public byte Code { get; set; }
        public ushort Identifier { get; set; }
        public ushort SequenceNumber { get; set; }

        public byte[] Build(ReadOnlySpan<byte> payload)
        {
            var message = new byte[HeaderLength + payload.Length];
            message[0] = Type;
            message[1] = Code;
            message[4] = (byte)(Identifier >> 8);
            message[5] = (byte)Identifier;
            message[6] = (byte)(SequenceNumber >> 8);
            message[7] = (byte)SequenceNumber;
            payload.CopyTo(message.AsSpan(HeaderLength));

            ushort checksum = Checksum.InternetChecksum(message);
            message[2] = (byte)(checksum >> 8);
            message[3] = (byte)checksum;
            return message;
        }

        public static IcmpHeader Parse(ReadOnlySpan<byte> message)
        {
            if (message.Length < HeaderLength)
            {
                throw new ArgumentException("ICMP message is shorter than 8 bytes.");
            }

            return new IcmpHeader
            {
                Type = message[0],
                Code = message[1],
                Identifier = (ushort)((message[4] << 8) | message[5]),
                SequenceNumber = (ushort)((message[6] << 8) | message[7])
            };
        }
    }
}
