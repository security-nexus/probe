using System.Collections.Generic;

namespace probe.Core.RawIp
{
    /// <summary>Human-readable names for common IPv4 protocol numbers (IANA "Protocol Numbers").</summary>
    public static class IpProtocolNames
    {
        private static readonly Dictionary<byte, string> Names = new()
        {
            { 1, "icmp" }, { 2, "igmp" }, { 4, "ip-in-ip" }, { 6, "tcp" }, { 17, "udp" },
            { 41, "ipv6" }, { 47, "gre" }, { 50, "esp" }, { 51, "ah" }, { 58, "ipv6-icmp" },
            { 89, "ospf" }, { 94, "ipip" }, { 112, "vrrp" }, { 115, "l2tp" }, { 132, "sctp" },
            { 137, "mpls-in-ip" }, { 255, "reserved" }
        };

        public static string GetName(byte protocol) => Names.TryGetValue(protocol, out string? name) ? name : $"proto-{protocol}";
    }
}
