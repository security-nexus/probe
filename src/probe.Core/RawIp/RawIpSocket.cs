using System;
using System.Net;
using System.Net.Sockets;

namespace probe.Core.RawIp
{
    /// <summary>
    /// Raw-socket send/receive helpers. A raw IPv4 socket with <c>IP_HDRINCL</c> lets callers send a
    /// fully crafted IPv4 packet; a raw ICMP socket receives the ICMP errors (TTL-exceeded,
    /// destination-unreachable) that traceroute/firewalk rely on. Both require elevation on Windows.
    /// </summary>
    public static class RawIpSocket
    {
        /// <summary>
        /// Opens a raw IPv4 socket with the IP header included. Throws <see cref="SocketException"/> or
        /// <see cref="System.Security.SecurityException"/> when the process is not elevated.
        /// </summary>
        public static Socket OpenRawIpSocket(byte ttl = 64)
        {
            var socket = new Socket(AddressFamily.InterNetwork, SocketType.Raw, ProtocolType.IP);
            socket.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.HeaderIncluded, true);
            socket.Ttl = (short)ttl; // Windows applies TTL via the socket option, not the crafted header field.
            return socket;
        }

        /// <summary>Opens a raw ICMP socket for receiving ICMP responses (echo replies and error messages).</summary>
        public static Socket OpenIcmpReceiver(int receiveTimeoutMs = 2000)
        {
            var socket = new Socket(AddressFamily.InterNetwork, SocketType.Raw, ProtocolType.Icmp);
            socket.ReceiveTimeout = receiveTimeoutMs;
            return socket;
        }

        /// <summary>Sends a fully crafted IPv4 packet to <paramref name="destination"/> (port is encoded in the packet).</summary>
        public static void SendRaw(Socket socket, byte[] packet, IPAddress destination, byte? ttl = null)
        {
            if (ttl is byte t)
            {
                socket.Ttl = (short)t;
            }

            socket.SendTo(packet, new IPEndPoint(destination, 0));
        }

        /// <summary>Receives an ICMP message, returning the message bytes and the sender's IP address.</summary>
        public static (byte[] Message, IPAddress Sender)? ReceiveIcmp(Socket socket)
        {
            var buffer = new byte[4096];
            EndPoint remote = new IPEndPoint(IPAddress.Any, 0);
            try
            {
                int received = socket.ReceiveFrom(buffer, ref remote);
                if (received <= 0)
                {
                    return null;
                }

                var sender = remote is IPEndPoint ip ? ip.Address : IPAddress.Any;
                return (buffer.AsSpan(0, received).ToArray(), sender);
            }
            catch (SocketException ex) when (ex.SocketErrorCode is SocketError.TimedOut or SocketError.WouldBlock)
            {
                return null;
            }
        }

        /// <summary>True when a raw IPv4 socket can be opened (i.e., the process is elevated and raw sockets are permitted).</summary>
        public static bool IsSupported()
        {
            try
            {
                using Socket socket = OpenRawIpSocket();
                return true;
            }
            catch (SocketException)
            {
                return false;
            }
            catch (System.Security.SecurityException)
            {
                return false;
            }
        }
    }
}
