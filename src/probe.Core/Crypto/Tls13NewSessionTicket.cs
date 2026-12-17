using System;
using System.Collections.Generic;

namespace probe.Core
{
    /// <summary>
    /// A parsed TLS 1.3 NewSessionTicket message (RFC 8446 section 4.6.1). The ticket is the
    /// resumption PSK identity used by a client to resume a session (or to attempt 0-RTT).
    /// </summary>
    public sealed class Tls13NewSessionTicket
    {
        /// <summary>The raw NewSessionTicket handshake message (including its 4-byte header).</summary>
        public byte[] Raw { get; init; } = Array.Empty<byte>();
        /// <summary>ticket_lifetime in seconds.</summary>
        public uint TicketLifetime { get; init; }
        /// <summary>ticket_age_add: obfuscation value added to the ticket age on resumption.</summary>
        public uint TicketAgeAdd { get; init; }
        /// <summary>ticket_nonce used to derive the resumption PSK (RFC 8446 section 4.6.1).</summary>
        public byte[] TicketNonce { get; init; } = Array.Empty<byte>();
        /// <summary>The opaque ticket, presented as the PSK identity in a resumption ClientHello.</summary>
        public byte[] Ticket { get; init; } = Array.Empty<byte>();
        /// <summary>Extensions carried in the ticket (e.g. early_data 0x002A signals 0-RTT acceptance).</summary>
        public List<TlsExtensionInfo> Extensions { get; init; } = new();
        /// <summary>Derived resumption PSK: HKDF-Expand-Label(resumption_master_secret, "resumption", nonce).</summary>
        public byte[] ResumptionPsk { get; set; } = Array.Empty<byte>();
    }

    /// <summary>Parses TLS 1.3 NewSessionTicket messages (RFC 8446 section 4.6.1).</summary>
    public static class Tls13NewSessionTicketParser
    {
        public static Tls13NewSessionTicket? Parse(byte[] message)
        {
            if (message is null || message.Length < 4)
            {
                return null;
            }

            // Handshake header: type (1) + 3-byte length, followed by the ticket body.
            byte type = message[0];
            int length = (message[1] << 16) | (message[2] << 8) | message[3];
            if (type != 0x04 || message.Length < 4 + length)
            {
                return null;
            }

            int offset = 4;
            int end = 4 + length;

            if (offset + 4 > end) return null;
            uint ticketLifetime = ReadUInt32(message, offset);
            offset += 4;

            if (offset + 4 > end) return null;
            uint ticketAgeAdd = ReadUInt32(message, offset);
            offset += 4;

            if (offset + 1 > end) return null;
            int nonceLength = message[offset];
            offset += 1;
            if (offset + nonceLength > end) return null;
            byte[] nonce = message.AsSpan(offset, nonceLength).ToArray();
            offset += nonceLength;

            if (offset + 2 > end) return null;
            int ticketLength = (message[offset] << 8) | message[offset + 1];
            offset += 2;
            if (offset + ticketLength > end) return null;
            byte[] ticket = message.AsSpan(offset, ticketLength).ToArray();
            offset += ticketLength;

            var extensions = new List<TlsExtensionInfo>();
            if (offset + 2 <= end)
            {
                int extensionsLength = (message[offset] << 8) | message[offset + 1];
                offset += 2;
                int extensionsEnd = offset + extensionsLength;
                while (offset + 4 <= extensionsEnd)
                {
                    ushort extType = (ushort)((message[offset] << 8) | message[offset + 1]);
                    offset += 2;
                    ushort extDataLength = (ushort)((message[offset] << 8) | message[offset + 1]);
                    offset += 2;
                    if (offset + extDataLength > extensionsEnd)
                    {
                        break;
                    }

                    extensions.Add(new TlsExtensionInfo
                    {
                        Type = extType,
                        Data = message.AsSpan(offset, extDataLength).ToArray()
                    });
                    offset += extDataLength;
                }
            }

            return new Tls13NewSessionTicket
            {
                Raw = message,
                TicketLifetime = ticketLifetime,
                TicketAgeAdd = ticketAgeAdd,
                TicketNonce = nonce,
                Ticket = ticket,
                Extensions = extensions,
            };
        }

        private static uint ReadUInt32(byte[] buffer, int offset) =>
            ((uint)buffer[offset] << 24) | ((uint)buffer[offset + 1] << 16) | ((uint)buffer[offset + 2] << 8) | buffer[offset + 3];
    }
}
