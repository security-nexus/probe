using System;
using System.Net;

namespace probe.Core.RawIp
{
    /// <summary>
    /// Builds a protocol-appropriate raw IPv4 probe packet: an ICMP echo for protocol 1, a TCP SYN for
    /// protocol 6, a UDP datagram for protocol 17, and a single payload byte for any other protocol
    /// number. Shared by the firewalk protocol sweep and the Npcap spoofed-sender so both emit valid,
    /// protocol-consistent packets rather than bare zero payloads.
    /// </summary>
    public static class ProbeTransport
    {
        public static byte[] BuildIpv4(IPAddress source, IPAddress destination, byte protocol)
        {
            byte[] transport = protocol switch
            {
                IpProtocolNumbers.Icmp => new IcmpHeader { Type = IcmpHeader.EchoRequest, Identifier = 0x1234, SequenceNumber = 1 }.Build(new byte[4]),
                IpProtocolNumbers.Tcp => new TcpHeader { SourcePort = 0x1234, DestinationPort = 0x0050, Syn = true }.Build(source, destination, ReadOnlySpan<byte>.Empty),
                IpProtocolNumbers.Udp => new UdpHeader { SourcePort = 0x1234, DestinationPort = 0x0050 }.Build(source, destination, new byte[] { 0x00 }),
                _ => new byte[1]
            };

            return new Ipv4Header { Protocol = protocol, Source = source, Destination = destination, Ttl = 64 }.Build(transport);
        }
    }
}
