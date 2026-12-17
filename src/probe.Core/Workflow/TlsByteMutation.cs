using System;

namespace probe.Core.Workflow
{
    /// <summary>A record-level byte mutation applied before a record is sent.</summary>
    public delegate byte[] TlsByteMutation(byte[] record);

    /// <summary>Built-in record mutations for workflow scripting (length / version / padding / arbitrary bytes).</summary>
    public static class TlsByteMutations
    {
        public static byte[] OverrideRecordVersion(byte[] record, ushort version)
        {
            byte[] mutated = (byte[])record.Clone();
            mutated[1] = (byte)(version >> 8);
            mutated[2] = (byte)version;
            return mutated;
        }

        /// <summary>Overrides the record length field (bytes 3-4) without resizing the record.</summary>
        public static byte[] OverrideRecordLength(byte[] record, ushort length)
        {
            byte[] mutated = (byte[])record.Clone();
            mutated[3] = (byte)(length >> 8);
            mutated[4] = (byte)length;
            return mutated;
        }

        /// <summary>Overrides the 3-byte handshake message length (bytes 6-8) inside a handshake record.</summary>
        public static byte[] OverrideHandshakeLength(byte[] record, int length)
        {
            byte[] mutated = (byte[])record.Clone();
            mutated[6] = (byte)(length >> 16);
            mutated[7] = (byte)(length >> 8);
            mutated[8] = (byte)length;
            return mutated;
        }

        public static byte[] OverrideBytes(byte[] record, int offset, byte[] replacement)
        {
            byte[] mutated = (byte[])record.Clone();
            replacement.CopyTo(mutated, offset);
            return mutated;
        }

        public static byte[] ZeroBytes(byte[] record, int offset, int count)
        {
            byte[] mutated = (byte[])record.Clone();
            Array.Clear(mutated, offset, count);
            return mutated;
        }

        public static byte[] Truncate(byte[] record, int length)
        {
            var mutated = new byte[length];
            Array.Copy(record, mutated, Math.Min(length, record.Length));
            return mutated;
        }

        public static byte[] InjectBytes(byte[] record, int offset, byte[] injected)
        {
            var mutated = new byte[record.Length + injected.Length];
            Array.Copy(record, 0, mutated, 0, offset);
            injected.CopyTo(mutated, offset);
            Array.Copy(record, offset, mutated, offset + injected.Length, record.Length - offset);
            return mutated;
        }
    }

    /// <summary>Helpers for building plaintext TLS records in a workflow.</summary>
    public static class TlsRecord
    {
        public static byte[] Wrap(byte type, ushort version, byte[] payload)
        {
            var record = new byte[5 + payload.Length];
            record[0] = type;
            record[1] = (byte)(version >> 8);
            record[2] = (byte)version;
            record[3] = (byte)(payload.Length >> 8);
            record[4] = (byte)payload.Length;
            payload.CopyTo(record, 5);
            return record;
        }

        public static byte[] Wrap(byte type, byte[] payload) => Wrap(type, 0x0303, payload);

        /// <summary>A dummy ChangeCipherSpec record (RFC 8446 appendix D.4 compatibility mode).</summary>
        public static byte[] ChangeCipherSpec => new byte[] { 0x14, 0x03, 0x03, 0x00, 0x01, 0x01 };
    }
}
