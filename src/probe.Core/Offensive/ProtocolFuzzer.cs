using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using probe.Core.RawIp;

namespace probe.Core.Offensive
{
    /// <summary>A single deterministic protocol-header mutation.</summary>
    public sealed class ProtocolMutation
    {
        public string Label { get; set; } = string.Empty;
        public string Description { get; set; } = string.Empty;
        public int Length { get; set; }
        public byte[] Packet { get; set; } = Array.Empty<byte>();
        public string Hex => Convert.ToHexString(Packet);
    }

    /// <summary>The observed response to one transmitted protocol mutation.</summary>
    public sealed class ProtocolFuzzResponse
    {
        public string Label { get; set; } = string.Empty;
        public bool Responded { get; set; }
        public string ResponderIp { get; set; } = string.Empty;
        public byte IcmpType { get; set; }
        public byte IcmpCode { get; set; }
        public long RoundTripMilliseconds { get; set; }
    }

    /// <summary>Result of a live protocol-fuzz run: the mutations plus their per-packet responses.</summary>
    public sealed class ProtocolFuzzResult
    {
        public string Target { get; set; } = string.Empty;
        public List<ProtocolMutation> Mutations { get; set; } = new();
        public List<ProtocolFuzzResponse> Responses { get; set; } = new();
        public string ErrorMessage { get; set; } = string.Empty;
    }

    /// <summary>
    /// Deterministic IPv4 header mutation (protocol-parameter fuzzing). Produces labeled variants —
    /// bad checksums, reserved/evil bits, fragment overlap, and TTL/ID/DSCP sweeps — that a caller
    /// can send over a raw socket to elicit differential responses from firewalls and stacks.
    /// </summary>
    public static class ProtocolFuzzer
    {
        public static List<ProtocolMutation> GenerateIpv4Mutations(Ipv4Header header, ReadOnlySpan<byte> payload)
        {
            byte[] basePacket = header.Build(payload);
            var mutations = new List<ProtocolMutation>();

            // Bad checksum: zero the header checksum field (do not recompute).
            byte[] bad = basePacket.ToArray();
            bad[10] = 0;
            bad[11] = 0;
            mutations.Add(new ProtocolMutation { Label = "bad-checksum", Description = "IPv4 header checksum zeroed.", Packet = bad, Length = bad.Length });

            // Reserved ("evil") bit: set bit 15 of the flags/fragment word.
            mutations.Add(Mutate(basePacket, 6, 0x80, "reserved-flag", "Reserved flag bit set (the RFC 3514 'evil bit')."));

            // Fragment overlap: more-fragments set with a non-zero offset.
            byte[] frag = basePacket.ToArray();
            frag[6] |= 0x20; // MF
            frag[7] |= 0x01; // offset = 1 (8 bytes)
            mutations.Add(WithChecksum(frag, "fragment-overlap", "More-fragments set with an 8-byte fragment offset."));

            // TTL sweep.
            foreach (byte ttl in new byte[] { 1, 2, 64, 128, 255 })
            {
                byte[] m = basePacket.ToArray();
                m[8] = ttl;
                mutations.Add(WithChecksum(m, $"ttl-{ttl}", $"TTL set to {ttl}."));
            }

            // Identification sweep.
            foreach (ushort id in new ushort[] { 0x0000, 0x0001, 0xFFFF })
            {
                byte[] m = basePacket.ToArray();
                m[4] = (byte)(id >> 8);
                m[5] = (byte)id;
                mutations.Add(WithChecksum(m, $"id-0x{id:X4}", $"Identification set to 0x{id:X4}."));
            }

            // DSCP sweep (top 6 bits of the TOS byte, ECN zeroed).
            foreach (byte dscp in new byte[] { 0x00, 0x28, 0xB8 })
            {
                byte[] m = basePacket.ToArray();
                m[1] = (byte)(dscp << 2);
                mutations.Add(WithChecksum(m, $"dscp-0x{dscp:X2}", $"DSCP set to 0x{dscp:X2}."));
            }

            return mutations;
        }

        /// <summary>Generates the mutation set for a target host (resolves it and crafts a demo UDP probe as the base packet).</summary>
        public static List<ProtocolMutation> GenerateForHost(string host)
        {
            IPAddress? destination = AddressResolution.ResolveIpv4(host);
            if (destination is null)
            {
                throw new ArgumentException($"Could not resolve '{host}' to an IPv4 address.", nameof(host));
            }

            IPAddress source = AddressResolution.GetLocalIpv4(destination);
            var header = new Ipv4Header { Protocol = IpProtocolNumbers.Udp, Source = source, Destination = destination, Ttl = 64 };
            return GenerateIpv4Mutations(header, new byte[] { 0x00 });
        }

        private static ProtocolMutation Mutate(byte[] basePacket, int offset, byte mask, string label, string description)
        {
            byte[] m = basePacket.ToArray();
            m[offset] |= mask;
            return WithChecksum(m, label, description);
        }

        private static ProtocolMutation WithChecksum(byte[] packet, string label, string description)
        {
            packet[10] = 0;
            packet[11] = 0;
            ushort checksum = Checksum.InternetChecksum(packet.AsSpan(0, Ipv4Header.HeaderLength));
            packet[10] = (byte)(checksum >> 8);
            packet[11] = (byte)checksum;
            return new ProtocolMutation { Label = label, Description = description, Packet = packet, Length = packet.Length };
        }

        /// <summary>
        /// Generates the IPv4 mutation set for a host and sends each variant over a raw socket, recording
        /// the ICMP response (or timeout) per mutation. Requires elevation (raw sockets).
        /// </summary>
        public static ProtocolFuzzResult Fuzz(string host, int timeoutMs = 2000)
        {
            var result = new ProtocolFuzzResult { Target = host };
            try
            {
                IPAddress? destination = AddressResolution.ResolveIpv4(host);
                if (destination is null)
                {
                    result.ErrorMessage = $"Could not resolve '{host}' to an IPv4 address.";
                    return result;
                }

                IPAddress source = AddressResolution.GetLocalIpv4(destination);
                var header = new Ipv4Header { Protocol = IpProtocolNumbers.Udp, Source = source, Destination = destination, Ttl = 64 };
                result.Mutations = GenerateIpv4Mutations(header, new byte[] { 0x00 });

                using Socket sender = RawIpSocket.OpenRawIpSocket();
                using Socket receiver = RawIpSocket.OpenIcmpReceiver(timeoutMs);

                foreach (ProtocolMutation mutation in result.Mutations)
                {
                    Stopwatch stopwatch = Stopwatch.StartNew();
                    RawIpSocket.SendRaw(sender, mutation.Packet, destination, 64);
                    (byte[] Message, IPAddress Sender)? reply = RawIpSocket.ReceiveIcmp(receiver);
                    stopwatch.Stop();

                    var response = new ProtocolFuzzResponse { Label = mutation.Label, Responded = reply is not null, RoundTripMilliseconds = stopwatch.ElapsedMilliseconds };
                    if (reply is { } r)
                    {
                        IcmpHeader icmp = IcmpHeader.Parse(r.Message);
                        response.ResponderIp = r.Sender.ToString();
                        response.IcmpType = icmp.Type;
                        response.IcmpCode = icmp.Code;
                    }

                    result.Responses.Add(response);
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
    }
}
