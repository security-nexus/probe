using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using probe.Core.RawIp;

namespace probe.Core.Reconnaissance
{
    /// <summary>How a firewalk/traceroute probe at a given TTL was answered.</summary>
    public enum FirewalkHopKind
    {
        /// <summary>An intermediate router answered ICMP time-exceeded.</summary>
        TtlExceeded,
        /// <summary>The target (or a device at the target) answered: echo-reply / destination-unreachable / TCP RST.</summary>
        TargetResponded,
        /// <summary>No answer within the timeout — the path/gateway silently dropped the probe.</summary>
        Filtered,
        /// <summary>The probe could not be sent.</summary>
        Error
    }

    /// <summary>The transport-layer probe type used for a firewalk.</summary>
    public enum FirewalkProbeKind
    {
        IcmpEcho,
        TcpSyn,
        Udp
    }

    /// <summary>The IPv4-over-IPv4 encapsulation wrapping a firewalk probe (encapsulated firewalking).</summary>
    public enum FirewalkEncapsulation
    {
        IpInIp,
        Gre
    }

    /// <summary>A single TTL step of a firewalk trace.</summary>
    public sealed class FirewalkHop
    {
        public int Ttl { get; set; }
        public FirewalkHopKind Kind { get; set; }
        public string ResponderIp { get; set; } = string.Empty;
        public byte IcmpType { get; set; }
        public byte IcmpCode { get; set; }
        public long RoundTripMilliseconds { get; set; }
    }

    /// <summary>Result of a firewalk / TTL-gate trace.</summary>
    public sealed class FirewalkResult
    {
        public string Target { get; set; } = string.Empty;
        public string SourceIp { get; set; } = string.Empty;
        public int Port { get; set; }
        public string ProbeKind { get; set; } = string.Empty;
        public List<FirewalkHop> Hops { get; set; } = new();
        public string ErrorMessage { get; set; } = string.Empty;
    }

    /// <summary>A speculatively-selected local source address and the TTL-gated path it takes to the target.</summary>
    public sealed class SpeculativeRoute
    {
        public string SourceIp { get; set; } = string.Empty;
        public List<FirewalkHop> Hops { get; set; } = new();
        /// <summary>True when at least one hop responded (the source is on a live egress path).</summary>
        public bool Routable { get; set; }
        /// <summary>True when the final hop was a target response (the source reached the target).</summary>
        public bool ReachedTarget { get; set; }
    }

    /// <summary>Divergence across speculated egress paths (multi-homing / split-tunnel detection).</summary>
    public sealed class RouteDivergenceResult
    {
        public bool Divergent { get; set; }
        public List<string> Signals { get; set; } = new();
    }

    /// <summary>A single port's firewalk ACL verdict.</summary>
    public sealed class FirewalkAclItem
    {
        public int Port { get; set; }
        /// <summary>"forwarded" (gateway allowed it), "blocked" (gateway dropped it), "open" (reached target), or "responded".</summary>
        public string Status { get; set; } = string.Empty;
        public string ResponderIp { get; set; } = string.Empty;
        public long RoundTripMilliseconds { get; set; }
    }

    /// <summary>Result of a firewalk port-ACL sweep through the target's gateway.</summary>
    public sealed class FirewalkAclResult
    {
        public string Target { get; set; } = string.Empty;
        public string ProbeKind { get; set; } = string.Empty;
        public string GatewayIp { get; set; } = string.Empty;
        public int GatewayTtl { get; set; }
        public List<FirewalkAclItem> Items { get; set; } = new();
        public string ErrorMessage { get; set; } = string.Empty;
    }

    /// <summary>A single IP-protocol-number probe result (nmap -sO style).</summary>
    public sealed class ProtocolSweepItem
    {
        public byte Protocol { get; set; }
        public string ProtocolName { get; set; } = string.Empty;
        /// <summary>"closed" (ICMP protocol-unreachable), "open" (any other response), or "open|filtered" (no response).</summary>
        public string Status { get; set; } = string.Empty;
        public string ResponderIp { get; set; } = string.Empty;
        public byte IcmpType { get; set; }
        public byte IcmpCode { get; set; }
    }

    /// <summary>Result of a raw IP-protocol sweep.</summary>
    public sealed class ProtocolSweepResult
    {
        public string Target { get; set; } = string.Empty;
        public List<ProtocolSweepItem> Results { get; set; } = new();
        public string ErrorMessage { get; set; } = string.Empty;
    }

    /// <summary>
    /// TTL-gate firewalking and native traceroute (RFC 791 TTL expiry / RFC 792 ICMP). Sends
    /// TTL-stepped TCP SYN / UDP / ICMP probes over a raw IPv4 socket and classifies the ICMP
    /// responses into hops, target responses, or drops. Requires elevation (raw sockets).
    /// </summary>
    public static class FirewalkChecker
    {
        public static FirewalkResult Trace(string host, int port, FirewalkProbeKind probeKind = FirewalkProbeKind.Udp, int maxHops = 30, int timeoutMs = 2000)
        {
            var result = new FirewalkResult { Target = host, Port = port, ProbeKind = probeKind.ToString() };
            try
            {
                IPAddress? target = AddressResolution.ResolveIpv4(host);
                if (target is null)
                {
                    result.ErrorMessage = "Could not resolve the target to an IPv4 address.";
                    return result;
                }

                IPAddress source = AddressResolution.GetLocalIpv4(target);
                result.SourceIp = source.ToString();
                using Socket sender = RawIpSocket.OpenRawIpSocket();
                using Socket receiver = RawIpSocket.OpenIcmpReceiver(timeoutMs);
                ushort identifier = (ushort)(Environment.ProcessId & 0xFFFF);

                for (int ttl = 1; ttl <= maxHops; ttl++)
                {
                    byte[] packet = BuildProbe(source, target, port, probeKind, identifier, (ushort)ttl);
                    System.Diagnostics.Stopwatch stopwatch = System.Diagnostics.Stopwatch.StartNew();
                    RawIpSocket.SendRaw(sender, packet, target, (byte)ttl);
                    (byte[] Message, IPAddress Sender)? reply = RawIpSocket.ReceiveIcmp(receiver);
                    stopwatch.Stop();

                    if (reply is null)
                    {
                        result.Hops.Add(new FirewalkHop { Ttl = ttl, Kind = FirewalkHopKind.Filtered, RoundTripMilliseconds = stopwatch.ElapsedMilliseconds });
                        continue;
                    }

                    FirewalkHop hop = ClassifyResponse(reply.Value.Message, reply.Value.Sender);
                    hop.Ttl = ttl;
                    hop.RoundTripMilliseconds = stopwatch.ElapsedMilliseconds;
                    result.Hops.Add(hop);

                    if (hop.Kind == FirewalkHopKind.TargetResponded)
                    {
                        return result;
                    }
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

        /// <summary>Classifies a received ICMP message into a firewalk hop (offline-testable).</summary>
        public static FirewalkHop ClassifyResponse(ReadOnlySpan<byte> icmpMessage, IPAddress responder)
        {
            IcmpHeader icmp = IcmpHeader.Parse(icmpMessage);
            return new FirewalkHop
            {
                ResponderIp = responder.ToString(),
                IcmpType = icmp.Type,
                IcmpCode = icmp.Code,
                Kind = icmp.Type switch
                {
                    IcmpHeader.TimeExceeded => FirewalkHopKind.TtlExceeded,
                    IcmpHeader.DestinationUnreachable or IcmpHeader.EchoReply => FirewalkHopKind.TargetResponded,
                    _ => FirewalkHopKind.TtlExceeded
                }
            };
        }

        /// <summary>
        /// Raw IP-protocol sweep (nmap -sO equivalent): sends a packet for each protocol number and
        /// classifies the ICMP response. Responses are attributed to the probe via the quoted packet in
        /// ICMP error messages. Status: "closed" (protocol-unreachable), "filtered" (other ICMP error),
        /// "open" (echo reply), or "open|filtered" (no attributable response). Requires elevation.
        /// </summary>
        public static ProtocolSweepResult ProtocolSweep(string host, IReadOnlyList<byte> protocols, int timeoutMs = 2000)
        {
            var result = new ProtocolSweepResult { Target = host };
            try
            {
                IPAddress? target = AddressResolution.ResolveIpv4(host);
                if (target is null)
                {
                    result.ErrorMessage = "Could not resolve the target to an IPv4 address.";
                    return result;
                }

                IPAddress source = AddressResolution.GetLocalIpv4(target);
                using Socket sender = RawIpSocket.OpenRawIpSocket();
                using Socket receiver = RawIpSocket.OpenIcmpReceiver(timeoutMs);

                foreach (byte protocol in protocols)
                {
                    RawIpSocket.SendRaw(sender, ProbeTransport.BuildIpv4(source, target, protocol), target);
                    (byte[] Message, IPAddress Sender)? reply = RawIpSocket.ReceiveIcmp(receiver);
                    result.Results.Add(reply is null
                        ? new ProtocolSweepItem { Protocol = protocol, ProtocolName = IpProtocolNames.GetName(protocol), Status = "open|filtered" }
                        : ClassifyProtocolSweepResponse(reply.Value.Message, reply.Value.Sender, protocol, target));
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

        /// <summary>
        /// Classifies a protocol-sweep ICMP response, attributing it to the probe via the quoted packet
        /// in ICMP error messages (offline-testable).
        /// </summary>
        public static ProtocolSweepItem ClassifyProtocolSweepResponse(ReadOnlySpan<byte> icmpMessage, IPAddress responder, byte protocol, IPAddress? expectedDestination = null)
        {
            IcmpHeader icmp = IcmpHeader.Parse(icmpMessage);
            var item = new ProtocolSweepItem
            {
                Protocol = protocol,
                ProtocolName = IpProtocolNames.GetName(protocol),
                ResponderIp = responder.ToString(),
                IcmpType = icmp.Type,
                IcmpCode = icmp.Code
            };

            // Attribute the response: ICMP error messages embed the original IP header ("quoted packet").
            // A response that does not quote our protocol/destination is not evidence for this probe.
            if (icmp.Type == IcmpHeader.DestinationUnreachable || icmp.Type == IcmpHeader.TimeExceeded)
            {
                (byte QuotedProtocol, IPAddress QuotedDestination)? quoted = TryExtractQuotedPacket(icmpMessage);
                if (quoted is null ||
                    quoted.Value.QuotedProtocol != protocol ||
                    (expectedDestination is not null && !quoted.Value.QuotedDestination.Equals(expectedDestination)))
                {
                    item.Status = "open|filtered";
                    return item;
                }
            }
            else if (icmp.Type == IcmpHeader.EchoReply && protocol != IpProtocolNumbers.Icmp)
            {
                // An echo reply only proves ICMP itself is open, not a non-ICMP protocol.
                item.Status = "open|filtered";
                return item;
            }

            item.Status = icmp.Type switch
            {
                IcmpHeader.DestinationUnreachable when icmp.Code == 2 => "closed", // RFC 792: protocol unreachable
                IcmpHeader.EchoReply => "open",
                IcmpHeader.DestinationUnreachable or IcmpHeader.TimeExceeded => "filtered",
                _ => "open"
            };

            return item;
        }

        /// <summary>
        /// Encapsulated firewalk: wraps a TTL-gated inner ICMP echo in IP-in-IP or GRE and sends it, so the
        /// outer header carries the packet to the target/gateway while the inner header's TTL gates how the
        /// unwrapped packet is treated. Distinguishes a middlebox that only inspects the outer header from
        /// one that unwraps and processes the inner packet. Requires elevation (raw sockets).
        /// </summary>
        public static FirewalkResult TraceEncapsulated(string host, int port, FirewalkEncapsulation encapsulation = FirewalkEncapsulation.IpInIp, int maxHops = 30, int timeoutMs = 2000)
        {
            var result = new FirewalkResult { Target = host, Port = port, ProbeKind = "encapsulated-" + encapsulation.ToString().ToLowerInvariant() };
            try
            {
                IPAddress? target = AddressResolution.ResolveIpv4(host);
                if (target is null)
                {
                    result.ErrorMessage = "Could not resolve the target to an IPv4 address.";
                    return result;
                }

                IPAddress source = AddressResolution.GetLocalIpv4(target);
                result.SourceIp = source.ToString();
                using Socket sender = RawIpSocket.OpenRawIpSocket();
                using Socket receiver = RawIpSocket.OpenIcmpReceiver(timeoutMs);
                ushort identifier = (ushort)(Environment.ProcessId & 0xFFFF);

                for (int ttl = 1; ttl <= maxHops; ttl++)
                {
                    byte[] outer = BuildEncapsulatedProbe(source, target, identifier, (byte)ttl, encapsulation);
                    Stopwatch stopwatch = Stopwatch.StartNew();
                    RawIpSocket.SendRaw(sender, outer, target, 64); // high outer TTL so the packet reaches the target/gateway
                    (byte[] Message, IPAddress Sender)? reply = RawIpSocket.ReceiveIcmp(receiver);
                    stopwatch.Stop();

                    if (reply is null)
                    {
                        result.Hops.Add(new FirewalkHop { Ttl = ttl, Kind = FirewalkHopKind.Filtered, RoundTripMilliseconds = stopwatch.ElapsedMilliseconds });
                        continue;
                    }

                    FirewalkHop hop = ClassifyResponse(reply.Value.Message, reply.Value.Sender);
                    hop.Ttl = ttl;
                    hop.RoundTripMilliseconds = stopwatch.ElapsedMilliseconds;
                    result.Hops.Add(hop);

                    if (hop.Kind == FirewalkHopKind.TargetResponded)
                    {
                        return result;
                    }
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

        /// <summary>
        /// Builds a TTL-gated inner ICMP echo wrapped in the chosen encapsulation (offline-testable).
        /// The outer header uses a high TTL; the inner header carries <paramref name="innerTtl"/> so that,
        /// once unwrapped, the inner packet's TTL gates the response.
        /// </summary>
        public static byte[] BuildEncapsulatedProbe(IPAddress source, IPAddress destination, ushort identifier, byte innerTtl, FirewalkEncapsulation encapsulation)
        {
            byte[] inner = BuildInnerProbe(source, destination, identifier, innerTtl);
            return WrapEncapsulated(inner, source, destination, encapsulation);
        }

        /// <summary>
        /// Speculative routing: enumerates the local IPv4 source addresses and, for each, speculatively
        /// traces the target's path (TTL-gated, up to <paramref name="maxHops"/> hops) with a raw socket
        /// bound to that source. With <paramref name="maxHops"/> = 1 it only checks whether the first hop
        /// is reachable; larger values map the full per-source egress path — revealing which paths are live
        /// without consulting the OS route table. Requires elevation (raw sockets).
        /// </summary>
        public static List<SpeculativeRoute> SpeculateRoutes(string host, int maxHops = 1, int timeoutMs = 2000)
        {
            var routes = new List<SpeculativeRoute>();
            try
            {
                IPAddress? target = AddressResolution.ResolveIpv4(host);
                if (target is null)
                {
                    return routes;
                }

                using Socket receiver = RawIpSocket.OpenIcmpReceiver(timeoutMs);
                ushort identifier = (ushort)(Environment.ProcessId & 0xFFFF);

                foreach (IPAddress source in EnumerateLocalIpv4())
                {
                    var route = new SpeculativeRoute { SourceIp = source.ToString() };
                    try
                    {
                        using Socket sender = RawIpSocket.OpenRawIpSocket();
                        sender.Bind(new IPEndPoint(source, 0));

                        for (int ttl = 1; ttl <= maxHops; ttl++)
                        {
                            byte[] probe = BuildProbe(source, target, 33434, FirewalkProbeKind.Udp, identifier, (ushort)ttl);
                            Stopwatch stopwatch = Stopwatch.StartNew();
                            RawIpSocket.SendRaw(sender, probe, target, (byte)ttl);
                            (byte[] Message, IPAddress Sender)? reply = RawIpSocket.ReceiveIcmp(receiver);
                            stopwatch.Stop();

                            FirewalkHop hop;
                            if (reply is null)
                            {
                                hop = new FirewalkHop { Ttl = ttl, Kind = FirewalkHopKind.Filtered, RoundTripMilliseconds = stopwatch.ElapsedMilliseconds };
                            }
                            else
                            {
                                hop = ClassifyResponse(reply.Value.Message, reply.Value.Sender);
                                hop.Ttl = ttl;
                                hop.RoundTripMilliseconds = stopwatch.ElapsedMilliseconds;
                            }

                            route.Hops.Add(hop);
                            if (hop.Kind == FirewalkHopKind.TargetResponded)
                            {
                                break;
                            }
                        }
                    }
                    catch (SocketException)
                    {
                        // Source not usable for raw egress.
                    }

                    route.Routable = route.Hops.Any(h => h.Kind != FirewalkHopKind.Filtered);
                    route.ReachedTarget = route.Hops.Count > 0 && route.Hops[^1].Kind == FirewalkHopKind.TargetResponded;
                    routes.Add(route);
                }
            }
            catch (SocketException)
            {
                // Raw socket unavailable (elevation required) — return an empty list.
            }
            catch (System.Security.SecurityException)
            {
                // Raw socket unavailable (elevation required).
            }

            return routes;
        }

        /// <summary>
        /// Compares speculated egress paths and flags divergence (distinct first-hop gateways, distinct hop
        /// counts, or some sources reaching the target while others are filtered) — offline-testable.
        /// </summary>
        public static RouteDivergenceResult CompareSpeculatedPaths(IReadOnlyList<SpeculativeRoute> routes)
        {
            var result = new RouteDivergenceResult();
            List<SpeculativeRoute> routable = routes.Where(r => r.Routable).ToList();
            if (routable.Count < 2)
            {
                return result;
            }

            List<string> firstHops = routable
                .Where(r => r.Hops.Count > 0 && r.Hops[0].Kind != FirewalkHopKind.Filtered)
                .Select(r => r.Hops[0].ResponderIp)
                .Where(ip => ip.Length > 0)
                .Distinct()
                .ToList();
            if (firstHops.Count > 1)
            {
                result.Divergent = true;
                result.Signals.Add($"Sources reach distinct first-hop gateways: {string.Join(", ", firstHops)}.");
            }

            List<int> hopCounts = routable.Select(r => r.Hops.Count).Distinct().ToList();
            if (hopCounts.Count > 1)
            {
                result.Divergent = true;
                result.Signals.Add($"Sources reach the target via different hop counts: {string.Join(", ", hopCounts)}.");
            }

            bool anyReached = routable.Any(r => r.ReachedTarget);
            bool anyNotReached = routable.Any(r => !r.ReachedTarget);
            if (anyReached && anyNotReached)
            {
                result.Divergent = true;
                result.Signals.Add("Some sources reached the target while others were filtered before it.");
            }

            return result;
        }

        /// <summary>
        /// Returns the gateway hop of a trace: the last intermediate router that answered time-exceeded
        /// before the target responded (offline-testable).
        /// </summary>
        public static FirewalkHop? FindGateway(FirewalkResult trace)
        {
            FirewalkHop? gateway = null;
            foreach (FirewalkHop hop in trace.Hops)
            {
                if (hop.Kind == FirewalkHopKind.TtlExceeded)
                {
                    gateway = hop;
                }
            }

            return gateway;
        }

        /// <summary>
        /// Classifies a firewalk ACL-probe response: time-exceeded => the gateway forwarded the packet
        /// ("forwarded"), destination-unreachable/echo-reply => the target answered ("open"), anything else
        /// => "responded". Silence (no reply) is classified by the caller as "blocked" (offline-testable).
        /// </summary>
        public static string ClassifyFirewalkResponse(ReadOnlySpan<byte> icmpMessage, IPAddress responder)
        {
            IcmpHeader icmp = IcmpHeader.Parse(icmpMessage);
            return icmp.Type switch
            {
                IcmpHeader.TimeExceeded => "forwarded",
                IcmpHeader.DestinationUnreachable or IcmpHeader.EchoReply => "open",
                _ => "responded"
            };
        }

        /// <summary>
        /// Classic firewalk: traces to the target to find the gateway, then probes each port at the
        /// gateway's hop distance so the packet expires at the gateway right after its forwarding decision —
        /// time-exceeded means the gateway allowed the port ("forwarded"), silence means it dropped it
        /// ("blocked"). This infers the gateway's ACL without access to it. Requires elevation (raw sockets).
        /// </summary>
        public static FirewalkAclResult FirewalkPortSweep(string host, IReadOnlyList<int> ports, FirewalkProbeKind probeKind = FirewalkProbeKind.TcpSyn, int maxHops = 30, int timeoutMs = 2000)
        {
            var result = new FirewalkAclResult { Target = host, ProbeKind = probeKind.ToString() };
            try
            {
                IPAddress? target = AddressResolution.ResolveIpv4(host);
                if (target is null)
                {
                    result.ErrorMessage = "Could not resolve the target to an IPv4 address.";
                    return result;
                }

                IPAddress source = AddressResolution.GetLocalIpv4(target);

                FirewalkResult trace = Trace(host, ports.Count > 0 ? ports[0] : 443, probeKind, maxHops, timeoutMs);
                if (trace.ErrorMessage.Length > 0)
                {
                    result.ErrorMessage = trace.ErrorMessage;
                    return result;
                }

                FirewalkHop? gateway = FindGateway(trace);
                int probeTtl = gateway is not null ? gateway.Ttl : 64;
                result.GatewayIp = gateway?.ResponderIp ?? string.Empty;
                result.GatewayTtl = probeTtl;

                using Socket sender = RawIpSocket.OpenRawIpSocket();
                using Socket receiver = RawIpSocket.OpenIcmpReceiver(timeoutMs);
                ushort identifier = (ushort)(Environment.ProcessId & 0xFFFF);

                foreach (int port in ports)
                {
                    byte[] probe = BuildProbe(source, target, port, probeKind, identifier, (ushort)probeTtl);
                    Stopwatch stopwatch = Stopwatch.StartNew();
                    RawIpSocket.SendRaw(sender, probe, target, (byte)probeTtl);
                    (byte[] Message, IPAddress Sender)? reply = RawIpSocket.ReceiveIcmp(receiver);
                    stopwatch.Stop();

                    var item = new FirewalkAclItem { Port = port, RoundTripMilliseconds = stopwatch.ElapsedMilliseconds };
                    if (reply is null)
                    {
                        item.Status = "blocked";
                    }
                    else
                    {
                        item.Status = ClassifyFirewalkResponse(reply.Value.Message, reply.Value.Sender);
                        item.ResponderIp = reply.Value.Sender.ToString();
                    }

                    result.Items.Add(item);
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

        /// <summary>
        /// Traditional firewalking: walks a gateway's ACL by probing a target behind it. Determines the
        /// <paramref name="gateway"/>'s hop distance by tracing to it (unless <paramref name="gatewayDistance"/>
        /// is supplied), then sends each port probe to <paramref name="target"/> at that TTL so the packet
        /// expires at the gateway right after its forwarding decision — time-exceeded means the gateway
        /// allowed the port ("forwarded"), silence means it denied it ("blocked"). Requires elevation.
        /// </summary>
        public static FirewalkAclResult Firewalk(string gateway, string target, IReadOnlyList<int> ports, FirewalkProbeKind probeKind = FirewalkProbeKind.TcpSyn, int gatewayDistance = 0, int maxHops = 30, int timeoutMs = 2000)
        {
            var result = new FirewalkAclResult { Target = target, ProbeKind = probeKind.ToString() };
            try
            {
                IPAddress? gatewayIp = AddressResolution.ResolveIpv4(gateway);
                IPAddress? targetIp = AddressResolution.ResolveIpv4(target);
                if (gatewayIp is null || targetIp is null)
                {
                    result.ErrorMessage = "Could not resolve the gateway or target to an IPv4 address.";
                    return result;
                }

                IPAddress source = AddressResolution.GetLocalIpv4(targetIp);

                int probeTtl = gatewayDistance;
                if (probeTtl <= 0)
                {
                    // Auto-determine the gateway's hop distance by tracing to it (ICMP echo is most likely answered).
                    FirewalkResult trace = Trace(gateway, 0, FirewalkProbeKind.IcmpEcho, maxHops, timeoutMs);
                    if (trace.ErrorMessage.Length > 0)
                    {
                        result.ErrorMessage = trace.ErrorMessage;
                        return result;
                    }

                    probeTtl = trace.Hops.Count > 0 ? trace.Hops[^1].Ttl : 1;
                }

                result.GatewayIp = gatewayIp.ToString();
                result.GatewayTtl = probeTtl;

                using Socket sender = RawIpSocket.OpenRawIpSocket();
                using Socket receiver = RawIpSocket.OpenIcmpReceiver(timeoutMs);
                ushort identifier = (ushort)(Environment.ProcessId & 0xFFFF);

                foreach (int port in ports)
                {
                    byte[] probe = BuildProbe(source, targetIp, port, probeKind, identifier, (ushort)probeTtl);
                    Stopwatch stopwatch = Stopwatch.StartNew();
                    RawIpSocket.SendRaw(sender, probe, targetIp, (byte)probeTtl);
                    (byte[] Message, IPAddress Sender)? reply = RawIpSocket.ReceiveIcmp(receiver);
                    stopwatch.Stop();

                    var item = new FirewalkAclItem { Port = port, RoundTripMilliseconds = stopwatch.ElapsedMilliseconds };
                    if (reply is null)
                    {
                        item.Status = "blocked";
                    }
                    else
                    {
                        item.Status = ClassifyFirewalkResponse(reply.Value.Message, reply.Value.Sender);
                        item.ResponderIp = reply.Value.Sender.ToString();
                    }

                    result.Items.Add(item);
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

        private static byte[] BuildInnerProbe(IPAddress source, IPAddress destination, ushort identifier, byte innerTtl)
        {
            byte[] icmp = new IcmpHeader { Type = IcmpHeader.EchoRequest, Identifier = identifier, SequenceNumber = innerTtl }.Build(new byte[8]);
            return new Ipv4Header { Protocol = IpProtocolNumbers.Icmp, Source = source, Destination = destination, Ttl = innerTtl }.Build(icmp);
        }

        private static byte[] WrapEncapsulated(byte[] inner, IPAddress source, IPAddress destination, FirewalkEncapsulation encapsulation)
        {
            switch (encapsulation)
            {
                case FirewalkEncapsulation.IpInIp:
                    return new Ipv4Header { Protocol = IpProtocolNumbers.IpInIp, Source = source, Destination = destination, Ttl = 64 }.Build(inner);
                case FirewalkEncapsulation.Gre:
                    byte[] greHeader = { 0x00, 0x00, 0x08, 0x00 }; // GRE, no optional fields, protocol type = IPv4 (0x0800)
                    byte[] payload = new byte[greHeader.Length + inner.Length];
                    greHeader.CopyTo(payload, 0);
                    inner.CopyTo(payload, greHeader.Length);
                    return new Ipv4Header { Protocol = IpProtocolNumbers.Gre, Source = source, Destination = destination, Ttl = 64 }.Build(payload);
                default:
                    throw new ArgumentOutOfRangeException(nameof(encapsulation));
            }
        }

        private static IEnumerable<IPAddress> EnumerateLocalIpv4()
        {
            var addresses = new List<IPAddress>();
            foreach (NetworkInterface nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up)
                {
                    continue;
                }

                foreach (UnicastIPAddressInformation address in nic.GetIPProperties().UnicastAddresses)
                {
                    if (address.Address.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(address.Address))
                    {
                        addresses.Add(address.Address);
                    }
                }
            }

            return addresses;
        }

        /// <summary>
        /// Extracts the quoted IPv4 packet from an ICMP error message (the original IP header embedded
        /// at offset 8), returning its protocol and destination, or null when not present.
        /// </summary>
        private static (byte Protocol, IPAddress Destination)? TryExtractQuotedPacket(ReadOnlySpan<byte> icmpMessage)
        {
            const int icmpHeaderLength = 8;
            if (icmpMessage.Length < icmpHeaderLength + Ipv4Header.HeaderLength)
            {
                return null;
            }

            int quotedOffset = icmpHeaderLength;
            if (icmpMessage[quotedOffset] >> 4 != 4) // not an IPv4 packet
            {
                return null;
            }

            return (icmpMessage[quotedOffset + 9], new IPAddress(icmpMessage.Slice(quotedOffset + 16, 4)));
        }

        private static byte[] BuildProbe(IPAddress source, IPAddress target, int port, FirewalkProbeKind kind, ushort identifier, ushort sequence)
        {
            byte[] transport;
            byte protocol;
            switch (kind)
            {
                case FirewalkProbeKind.IcmpEcho:
                    transport = new IcmpHeader { Type = IcmpHeader.EchoRequest, Identifier = identifier, SequenceNumber = sequence }.Build(new byte[8]);
                    protocol = IpProtocolNumbers.Icmp;
                    break;
                case FirewalkProbeKind.TcpSyn:
                    transport = new TcpHeader
                    {
                        SourcePort = identifier,
                        DestinationPort = (ushort)port,
                        Syn = true,
                        SequenceNumber = sequence
                    }.Build(source, target, ReadOnlySpan<byte>.Empty);
                    protocol = IpProtocolNumbers.Tcp;
                    break;
                case FirewalkProbeKind.Udp:
                default:
                    transport = new UdpHeader { SourcePort = identifier, DestinationPort = (ushort)port }.Build(source, target, new byte[] { 0x00 });
                    protocol = IpProtocolNumbers.Udp;
                    break;
            }

            return new Ipv4Header { Protocol = protocol, Source = source, Destination = target }.Build(transport);
        }
    }
}
