using System;

namespace probe.Core.RawIp
{
    /// <summary>
    /// Well-known IPv4 protocol numbers used by the raw packet layer (RFC 790 / IANA "Protocol Numbers").
    /// </summary>
    public static class IpProtocolNumbers
    {
        public const byte Icmp = 1;
        public const byte IpInIp = 4;
        public const byte Tcp = 6;
        public const byte Udp = 17;
        public const byte Ipv6InIpv4 = 41; // IPv6 encapsulation
        public const byte Gre = 47;
    }

    /// <summary>
    /// RFC 1071 Internet checksum: the 16-bit one's complement of the one's complement sum of
    /// the 16-bit words of the input (odd trailing byte padded with a zero high byte).
    /// </summary>
    public static class Checksum
    {
        public static ushort InternetChecksum(ReadOnlySpan<byte> data)
        {
            uint sum = 0;
            int i = 0;
            while (i + 1 < data.Length)
            {
                sum += (uint)((data[i] << 8) | data[i + 1]);
                i += 2;
            }

            if (i < data.Length)
            {
                sum += (uint)(data[i] << 8);
            }

            while ((sum >> 16) != 0)
            {
                sum = (sum & 0xFFFF) + (sum >> 16);
            }

            return (ushort)~sum;
        }

        /// <summary>True when <paramref name="data"/>'s 16-bit one's complement sum is 0xFFFF (checksum valid).</summary>
        public static bool IsValid(ReadOnlySpan<byte> data) => InternetChecksum(data) == 0;
    }
}
