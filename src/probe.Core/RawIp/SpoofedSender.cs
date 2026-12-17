using System;
using System.Net;

namespace probe.Core.RawIp
{
    /// <summary>Outcome of a spoofed-frame injection attempt.</summary>
    public enum SpoofSendStatus
    {
        Success,
        NotInstalled,
        NoAdapter,
        OpenFailed,
        SendFailed,
        InvalidPacket
    }

    /// <summary>Result of a spoofed-frame injection attempt.</summary>
    public sealed class SpoofSendResult
    {
        public SpoofSendStatus Status { get; set; }
        public string StatusName => Status.ToString();
        public string Device { get; set; } = string.Empty;
        public int BytesSent { get; set; }
        public string ErrorMessage { get; set; } = string.Empty;
    }

    /// <summary>
    /// Source-address spoofing via Npcap frame injection. Windows raw sockets cannot spoof the source
    /// IP/MAC; Npcap can, by injecting a full Ethernet frame. Crafting the frame is offline-testable;
    /// injecting it requires Npcap + elevation and returns a clear status when unavailable.
    /// </summary>
    public static class SpoofedSender
    {
        public static SpoofSendResult SendSpoofedIpv4(string? device, byte[] sourceMac, byte[] destinationMac, byte[] ipv4Packet)
        {
            var result = new SpoofSendResult { Device = device ?? "(default)" };
            PacketCaptureInjection.Initialize();

            if (!PacketCaptureInjection.IsInstalled)
            {
                result.Status = SpoofSendStatus.NotInstalled;
                result.ErrorMessage = "Npcap is not installed.";
                return result;
            }

            if (sourceMac.Length != 6 || destinationMac.Length != 6)
            {
                result.Status = SpoofSendStatus.InvalidPacket;
                result.ErrorMessage = "MAC addresses must be 6 bytes.";
                return result;
            }

            byte[] frame = new EthernetFrame
            {
                SourceMac = sourceMac,
                DestinationMac = destinationMac,
                EtherType = EthernetFrame.EtherTypeIpv4
            }.Build(ipv4Packet);

            IntPtr handle = PacketCaptureInjection.TryOpenAdapter(device, out string openError);
            if (handle == IntPtr.Zero)
            {
                result.Status = SpoofSendStatus.OpenFailed;
                result.ErrorMessage = openError;
                return result;
            }

            try
            {
                if (!PacketCaptureInjection.SendPacket(handle, frame, out string sendError))
                {
                    result.Status = SpoofSendStatus.SendFailed;
                    result.ErrorMessage = sendError;
                    return result;
                }
            }
            finally
            {
                PacketCaptureInjection.CloseAdapter(handle);
            }

            result.Status = SpoofSendStatus.Success;
            result.BytesSent = frame.Length;
            return result;
        }

        /// <summary>Builds an Ethernet frame carrying an IPv4 packet with a spoofed source IP (offline-testable).</summary>
        public static byte[] BuildSpoofedFrame(IPAddress spoofedSource, IPAddress destination, byte protocol, byte[] sourceMac, byte[] destinationMac, ReadOnlySpan<byte> payload)
        {
            byte[] ipv4 = new Ipv4Header { Protocol = protocol, Source = spoofedSource, Destination = destination, Ttl = 64 }.Build(payload);
            return new EthernetFrame { SourceMac = sourceMac, DestinationMac = destinationMac, EtherType = EthernetFrame.EtherTypeIpv4 }.Build(ipv4);
        }

        /// <summary>
        /// Builds an Ethernet frame carrying a protocol-appropriate IPv4 probe (ICMP echo / TCP SYN / UDP)
        /// with a spoofed source address (offline-testable).
        /// </summary>
        public static byte[] BuildSpoofedProbe(IPAddress spoofedSource, IPAddress destination, byte protocol, byte[] sourceMac, byte[] destinationMac)
        {
            byte[] ipv4 = ProbeTransport.BuildIpv4(spoofedSource, destination, protocol);
            return new EthernetFrame { SourceMac = sourceMac, DestinationMac = destinationMac, EtherType = EthernetFrame.EtherTypeIpv4 }.Build(ipv4);
        }
    }
}
