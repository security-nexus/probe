using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

namespace probe.Core.RawIp
{
    /// <summary>
    /// Npcap/WinPcap injection via P/Invoke to wpcap.dll. Enables link-layer frame injection with an
    /// arbitrary (spoofed) source MAC/IP — something Windows raw sockets do not permit. Loading the
    /// library and querying its version work without elevation; opening an adapter for capture or
    /// injection requires the Npcap driver and elevation.
    /// </summary>
    public static class PacketCaptureInjection
    {
        private const int PcapErrbufSize = 256;

        private static IntPtr _library;
        private static PcapLibVersion? _libVersion;
        private static PcapLookupDev? _lookupDev;
        private static PcapFindAllDevs? _findAllDevs;
        private static PcapFreeAllDevs? _freeAllDevs;
        private static PcapOpenLive? _openLive;
        private static PcapSendPacket? _sendPacket;
        private static PcapClose? _close;

        /// <summary>True once wpcap.dll has been located and its exports resolved.</summary>
        public static bool IsInstalled { get; private set; }

        /// <summary>The pcap_lib_version() string (e.g. "Npcap version 1.79, based on libpcap version 1.10.4").</summary>
        public static string? Version { get; private set; }

        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate IntPtr PcapLibVersion();

        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate IntPtr PcapLookupDev([MarshalAs(UnmanagedType.LPStr)] StringBuilder errbuf);

        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate int PcapFindAllDevs(ref IntPtr alldevsp, [MarshalAs(UnmanagedType.LPStr)] StringBuilder errbuf);

        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate void PcapFreeAllDevs(IntPtr alldevsp);

        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate IntPtr PcapOpenLive(
            [MarshalAs(UnmanagedType.LPStr)] string device, int snaplen, int promisc, int toMs,
            [MarshalAs(UnmanagedType.LPStr)] StringBuilder errbuf);

        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate int PcapSendPacket(IntPtr handle, byte[] packet, int size);

        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate void PcapClose(IntPtr handle);

        /// <summary>Locates and loads wpcap.dll, resolving its exports. Idempotent and non-throwing.</summary>
        public static void Initialize()
        {
            if (_library != IntPtr.Zero)
            {
                return;
            }

            string? path = FindPacketCaptureLibraryPath();
            if (path is null)
            {
                return;
            }

            try
            {
                _library = NativeLibrary.Load(path);
                _libVersion = GetDelegate<PcapLibVersion>(_library, "pcap_lib_version");
                _lookupDev = GetDelegate<PcapLookupDev>(_library, "pcap_lookupdev");
                _findAllDevs = GetDelegate<PcapFindAllDevs>(_library, "pcap_findalldevs");
                _freeAllDevs = GetDelegate<PcapFreeAllDevs>(_library, "pcap_freealldevs");
                _openLive = GetDelegate<PcapOpenLive>(_library, "pcap_open_live");
                _sendPacket = GetDelegate<PcapSendPacket>(_library, "pcap_sendpacket");
                _close = GetDelegate<PcapClose>(_library, "pcap_close");
                Version = Marshal.PtrToStringAnsi(_libVersion());
                IsInstalled = true;
            }
            catch
            {
                _library = IntPtr.Zero;
                IsInstalled = false;
            }
        }

        /// <summary>Enumerates the available capture devices as (name, description).</summary>
        public static List<(string Name, string Description)> ListDevices()
        {
            Initialize();
            var devices = new List<(string, string)>();
            if (_library == IntPtr.Zero || _findAllDevs is null || _freeAllDevs is null)
            {
                return devices;
            }

            var errbuf = new StringBuilder(PcapErrbufSize);
            IntPtr alldevsp = IntPtr.Zero;
            if (_findAllDevs(ref alldevsp, errbuf) != 0)
            {
                return devices;
            }

            try
            {
                IntPtr current = alldevsp;
                while (current != IntPtr.Zero)
                {
                    // pcap_if_t (x64): next(0), name(8), description(16), addresses(24), flags(32).
                    IntPtr namePtr = Marshal.ReadIntPtr(current, 8);
                    IntPtr descriptionPtr = Marshal.ReadIntPtr(current, 16);
                    devices.Add((
                        Marshal.PtrToStringAnsi(namePtr) ?? string.Empty,
                        Marshal.PtrToStringAnsi(descriptionPtr) ?? string.Empty));
                    current = Marshal.ReadIntPtr(current, 0);
                }
            }
            finally
            {
                _freeAllDevs(alldevsp);
            }

            return devices;
        }

        /// <summary>Returns the default capture device name, or null when none can be determined.</summary>
        public static string? GetDefaultDevice()
        {
            Initialize();
            if (_library == IntPtr.Zero || _lookupDev is null)
            {
                return null;
            }

            IntPtr namePtr = _lookupDev(new StringBuilder(PcapErrbufSize));
            return namePtr == IntPtr.Zero ? null : Marshal.PtrToStringAnsi(namePtr);
        }

        /// <summary>Opens <paramref name="device"/> (or the default) for injection, or returns an error string.</summary>
        public static IntPtr TryOpenAdapter(string? device, out string error)
        {
            Initialize();
            error = string.Empty;
            if (_library == IntPtr.Zero || _openLive is null)
            {
                error = "Npcap is not installed.";
                return IntPtr.Zero;
            }

            string target = device ?? GetDefaultDevice() ?? string.Empty;
            if (target.Length == 0)
            {
                error = "No capture adapter found.";
                return IntPtr.Zero;
            }

            IntPtr handle = _openLive(target, 65536, 0, 1000, new StringBuilder(PcapErrbufSize));
            if (handle == IntPtr.Zero)
            {
                error = $"pcap_open_live failed for '{target}'.";
            }

            return handle;
        }

        public static void CloseAdapter(IntPtr handle)
        {
            if (_library != IntPtr.Zero && handle != IntPtr.Zero && _close is not null)
            {
                _close(handle);
            }
        }

        public static bool SendPacket(IntPtr handle, byte[] frame, out string error)
        {
            error = string.Empty;
            if (_library == IntPtr.Zero || handle == IntPtr.Zero || _sendPacket is null)
            {
                error = "No open adapter.";
                return false;
            }

            if (_sendPacket(handle, frame, frame.Length) != 0)
            {
                error = "pcap_sendpacket failed.";
                return false;
            }

            return true;
        }

        private static T GetDelegate<T>(IntPtr library, string name) where T : Delegate
        {
            return Marshal.GetDelegateForFunctionPointer<T>(NativeLibrary.GetExport(library, name));
        }

        private static string? FindPacketCaptureLibraryPath()
        {
            string systemDirectory = Environment.SystemDirectory;
            string[] candidates =
            {
                Path.Combine(systemDirectory, "Npcap", "wpcap.dll"),
                Path.Combine(systemDirectory, "wpcap.dll"),
                Path.Combine(systemDirectory, "WinPcap", "wpcap.dll")
            };

            foreach (string candidate in candidates)
            {
                if (File.Exists(candidate))
                {
                    return candidate;
                }
            }

            return null;
        }
    }
}
