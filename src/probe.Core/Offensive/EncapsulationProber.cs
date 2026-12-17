using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using probe.Core.RawIp;

namespace probe.Core.Offensive
{
    /// <summary>A single crafted encapsulation packet.</summary>
    public sealed class EncapsulationPacket
    {
        public string Kind { get; set; } = string.Empty;
        public byte OuterProtocol { get; set; }
        public int Length { get; set; }
        public byte[] Packet { get; set; } = Array.Empty<byte>();
        public string Hex => Convert.ToHexString(Packet);
    }

    /// <summary>The observed response to one transmitted encapsulation probe.</summary>
    public sealed class EncapsulationProbeResponse
    {
        public string Kind { get; set; } = string.Empty;
        public byte OuterProtocol { get; set; }
        public bool Responded { get; set; }
        public string ResponderIp { get; set; } = string.Empty;
        public byte IcmpType { get; set; }
        public byte IcmpCode { get; set; }
        public long RoundTripMilliseconds { get; set; }
        /// <summary>"open" (echo-reply — inner ICMP was processed), "closed" (protocol-unreachable), "filtered" (no response), or "responded".</summary>
        public string Status { get; set; } = string.Empty;
    }

    /// <summary>Result of building a set of nested-encapsulation probes.</summary>
    public sealed class EncapsulationResult
    {
        public string Target { get; set; } = string.Empty;
        public string Source { get; set; } = string.Empty;
        public List<EncapsulationPacket> Packets { get; set; } = new();
        public List<EncapsulationProbeResponse> Responses { get; set; } = new();
        public List<VulnerabilityFinding> Findings { get; set; } = new();
        public string ErrorMessage { get; set; } = string.Empty;
    }

    /// <summary>
    /// Crafts nested / ambiguous IP encapsulation (RFC 2003 IP-in-IP, RFC 2784 GRE, RFC 4213
    /// IPv6-in-IPv4) to probe how middleboxes and DPI engines parse the inner vs outer header.
    /// Offline: produces the encapsulated packets; sending them requires a raw socket (elevation).
    /// </summary>
    public static class EncapsulationProber
    {
        /// <summary>Wraps a full IPv4 packet inside another IPv4 header (protocol 4).</summary>
        public static EncapsulationPacket BuildIpInIp(byte[] innerIpv4Packet, IPAddress source, IPAddress destination)
        {
            byte[] packet = new Ipv4Header { Protocol = IpProtocolNumbers.IpInIp, Source = source, Destination = destination, Ttl = 64 }.Build(innerIpv4Packet);
            return new EncapsulationPacket { Kind = "IP-in-IP", OuterProtocol = IpProtocolNumbers.IpInIp, Packet = packet, Length = packet.Length };
        }

        /// <summary>Wraps a full IPv4 packet inside a GRE header (protocol 47).</summary>
        public static EncapsulationPacket BuildGre(byte[] innerIpv4Packet, IPAddress source, IPAddress destination)
        {
            byte[] greHeader = { 0x00, 0x00, 0x08, 0x00 }; // no optional fields, protocol type = IPv4 (0x0800)
            byte[] payload = new byte[greHeader.Length + innerIpv4Packet.Length];
            greHeader.CopyTo(payload, 0);
            innerIpv4Packet.CopyTo(payload, greHeader.Length);

            byte[] packet = new Ipv4Header { Protocol = IpProtocolNumbers.Gre, Source = source, Destination = destination, Ttl = 64 }.Build(payload);
            return new EncapsulationPacket { Kind = "GRE", OuterProtocol = IpProtocolNumbers.Gre, Packet = packet, Length = packet.Length };
        }

        /// <summary>Wraps a full IPv6 packet inside an IPv4 header (protocol 41).</summary>
        public static EncapsulationPacket BuildIpv6InIpv4(byte[] innerIpv6Packet, IPAddress source, IPAddress destination)
        {
            byte[] packet = new Ipv4Header { Protocol = IpProtocolNumbers.Ipv6InIpv4, Source = source, Destination = destination, Ttl = 64 }.Build(innerIpv6Packet);
            return new EncapsulationPacket { Kind = "IPv6-in-IPv4", OuterProtocol = IpProtocolNumbers.Ipv6InIpv4, Packet = packet, Length = packet.Length };
        }

        /// <summary>Builds all three encapsulation probes around a single inner IPv4 packet.</summary>
        public static EncapsulationResult Build(IPAddress source, IPAddress destination, byte[] innerIpv4Packet)
        {
            var result = new EncapsulationResult { Target = destination.ToString(), Source = source.ToString() };
            try
            {
                result.Packets.Add(BuildIpInIp(innerIpv4Packet, source, destination));
                result.Packets.Add(BuildGre(innerIpv4Packet, source, destination));

                byte[] innerIpv6 = new Ipv6Header
                {
                    NextHeader = IpProtocolNumbers.Udp,
                    Source = IPAddress.IPv6Loopback,
                    Destination = IPAddress.IPv6Loopback
                }.Build(new byte[] { 0x00 });
                result.Packets.Add(BuildIpv6InIpv4(innerIpv6, source, destination));

                result.Findings.Add(new VulnerabilityFinding
                {
                    Name = "Encapsulation overload probes crafted",
                    Severity = "Info",
                    Description = "Nested IP-in-IP / GRE / IPv6-in-IPv4 packets were built to probe how the target's middlebox or DPI engine parses the inner vs outer header. Sending them requires elevation (raw sockets).",
                    Evidence = $"{result.Packets.Count} encapsulated probes for {destination}."
                });
            }
            catch (Exception ex)
            {
                result.ErrorMessage = ex.Message;
            }

            return result;
        }
        /// <summary>Builds all three encapsulation probes for a host (resolves the target and crafts a demo inner ICMP packet).</summary>
        public static EncapsulationResult BuildForHost(string host)
        {
            var result = new EncapsulationResult { Target = host };
            try
            {
                IPAddress? destination = AddressResolution.ResolveIpv4(host);
                if (destination is null)
                {
                    result.ErrorMessage = "Could not resolve the target to an IPv4 address.";
                    return result;
                }

                IPAddress source = AddressResolution.GetLocalIpv4(destination);
                byte[] inner = BuildDemoInnerPacket(source, destination);
                return Build(source, destination, inner);
            }
            catch (Exception ex)
            {
                result.ErrorMessage = ex.Message;
                return result;
            }
        }

        private static byte[] BuildDemoInnerPacket(IPAddress source, IPAddress destination)
        {
            byte[] icmp = new IcmpHeader { Type = IcmpHeader.EchoRequest, Identifier = 0x1234, SequenceNumber = 1 }.Build(new byte[4]);
            return new Ipv4Header { Protocol = IpProtocolNumbers.Icmp, Source = source, Destination = destination, Ttl = 64 }.Build(icmp);
        }

        /// <summary>
        /// Builds the three encapsulation probes and sends each over a raw IPv4 socket, recording the
        /// ICMP response (or timeout) per packet. Requires elevation (raw sockets); a clear error is set
        /// when unavailable.
        /// </summary>
        public static EncapsulationResult Probe(string host, int timeoutMs = 2000)
        {
            EncapsulationResult result = BuildForHost(host);
            if (result.ErrorMessage.Length > 0 || result.Packets.Count == 0)
            {
                return result;
            }

            try
            {
                IPAddress? target = AddressResolution.ResolveIpv4(host);
                if (target is null)
                {
                    result.ErrorMessage = "Could not resolve the target to an IPv4 address.";
                    return result;
                }

                using Socket sender = RawIpSocket.OpenRawIpSocket();
                using Socket receiver = RawIpSocket.OpenIcmpReceiver(timeoutMs);

                foreach (EncapsulationPacket packet in result.Packets)
                {
                    Stopwatch stopwatch = Stopwatch.StartNew();
                    RawIpSocket.SendRaw(sender, packet.Packet, target, 64);
                    (byte[] Message, IPAddress Sender)? reply = RawIpSocket.ReceiveIcmp(receiver);
                    stopwatch.Stop();

                    result.Responses.Add(BuildResponse(packet, reply, stopwatch.ElapsedMilliseconds));
                }
            }
            catch (SocketException ex)
            {
                result.ErrorMessage = "Raw socket unavailable (elevation required): " + ex.Message;
            }
            catch (System.Security.SecurityException ex)
            {
                result.ErrorMessage = "Raw socket unavailable (elevation required): " + ex.Message;
            }
            catch (Exception ex)
            {
                result.ErrorMessage = ex.Message;
            }

            return result;
        }

        private static EncapsulationProbeResponse BuildResponse(EncapsulationPacket packet, (byte[] Message, IPAddress Sender)? reply, long rttMs)
        {
            var response = new EncapsulationProbeResponse
            {
                Kind = packet.Kind,
                OuterProtocol = packet.OuterProtocol,
                Responded = reply is not null,
                RoundTripMilliseconds = rttMs
            };

            if (reply is not { } r)
            {
                response.Status = "filtered";
                return response;
            }

            IcmpHeader icmp = IcmpHeader.Parse(r.Message);
            response.ResponderIp = r.Sender.ToString();
            response.IcmpType = icmp.Type;
            response.IcmpCode = icmp.Code;
            response.Status = (icmp.Type, icmp.Code) switch
            {
                (IcmpHeader.EchoReply, _) => "open",
                (IcmpHeader.DestinationUnreachable, 2) => "closed", // protocol unreachable: the target does not process this encapsulation
                _ => "responded"
            };
            return response;
        }
    }
}
