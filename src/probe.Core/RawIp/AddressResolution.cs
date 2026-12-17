using System.Linq;
using System.Net;
using System.Net.Sockets;

namespace probe.Core.RawIp
{
    /// <summary>Host/IP resolution helpers shared by the raw-IP checkers.</summary>
    public static class AddressResolution
    {
        /// <summary>Resolves a host or IP literal to an IPv4 address, or null when it is not an IPv4 address.</summary>
        public static IPAddress? ResolveIpv4(string host)
        {
            if (IPAddress.TryParse(host, out IPAddress? parsed))
            {
                return parsed.AddressFamily == AddressFamily.InterNetwork ? parsed : null;
            }

            return Dns.GetHostAddresses(host).FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork);
        }

        /// <summary>Determines the local IPv4 address the OS would use to reach <paramref name="target"/>.</summary>
        public static IPAddress GetLocalIpv4(IPAddress target)
        {
            using var udp = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            udp.Connect(target, 1); // UDP connect binds the route without sending a packet.
            return ((IPEndPoint)udp.LocalEndPoint!).Address;
        }
    }
}
