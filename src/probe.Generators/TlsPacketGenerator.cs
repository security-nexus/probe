using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Text;
using System.Text;

namespace probe.Generators
{
    [Generator]
    public class TlsPacketGenerator : ISourceGenerator
    {
        public void Initialize(GeneratorInitializationContext context) {}

        public void Execute(GeneratorExecutionContext context)
        {
            var source = @"// Auto-generated
using System;
using System.Runtime.CompilerServices;

namespace probe.Core.Serialization
{
    /// <summary>
    /// Source-generated zero-allocation span writer.
    /// </summary>
    public ref struct TlsSpanWriter
    {
        private Span<byte> _buffer;
        public int Position { get; private set; }

        public TlsSpanWriter(Span<byte> buffer)
        {
            _buffer = buffer;
            Position = 0;
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public void WriteUInt16BigEndian(ushort value)
        {
            _buffer[Position++] = (byte)(value >> 8);
            _buffer[Position++] = (byte)value;
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public void WriteUInt24BigEndian(uint value)
        {
            _buffer[Position++] = (byte)(value >> 16);
            _buffer[Position++] = (byte)(value >> 8);
            _buffer[Position++] = (byte)value;
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public void WriteBytes(scoped ReadOnlySpan<byte> data)
        {
            data.CopyTo(_buffer.Slice(Position));
            Position += data.Length;
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public void WriteByte(byte data)
        {
            _buffer[Position++] = data;
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public void BackpatchUInt16(int position, ushort value)
        {
            _buffer[position] = (byte)(value >> 8);
            _buffer[position + 1] = (byte)value;
        }
    }

    /// <summary>
    /// Source-generated zero-allocation span reader.
    /// </summary>
    public ref struct TlsSpanReader
    {
        private ReadOnlySpan<byte> _buffer;
        public int Position { get; private set; }

        public TlsSpanReader(ReadOnlySpan<byte> buffer)
        {
            _buffer = buffer;
            Position = 0;
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public ushort ReadUInt16BigEndian()
        {
            ushort value = (ushort)((_buffer[Position] << 8) | _buffer[Position + 1]);
            Position += 2;
            return value;
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public uint ReadUInt24BigEndian()
        {
            uint value = (uint)((_buffer[Position] << 16) | (_buffer[Position + 1] << 8) | _buffer[Position + 2]);
            Position += 3;
            return value;
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public ReadOnlySpan<byte> ReadBytes(int length)
        {
            var slice = _buffer.Slice(Position, length);
            Position += length;
            return slice;
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public byte ReadByte()
        {
            return _buffer[Position++];
        }

        public bool IsEof => Position >= _buffer.Length;
        public int Remaining => _buffer.Length - Position;
    }
}
";
            context.AddSource("TlsSpanSerialization.g.cs", SourceText.From(source, Encoding.UTF8));

            var extSource = @"// Auto-generated
using System;
using System.Text;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;

namespace probe.Core.Serialization
{
    public static class TlsExtensionSerializer
    {
        public static void WriteSni(ref TlsSpanWriter writer, string hostName)
        {
            writer.WriteUInt16BigEndian(0x0000); // Extension Type
            int startPos = writer.Position;
            writer.WriteUInt16BigEndian(0); // Ext length placeholder
            
            int listLenPos = writer.Position;
            writer.WriteUInt16BigEndian(0); // list length placeholder
            writer.WriteByte(0); // host_name type
            
            byte[] hostBytes = Encoding.UTF8.GetBytes(hostName);
            writer.WriteUInt16BigEndian((ushort)hostBytes.Length);
            writer.WriteBytes(hostBytes);
            
            // Backpatch lengths
            int extLen = writer.Position - startPos - 2;
            writer.BackpatchUInt16(startPos, (ushort)extLen);
            writer.BackpatchUInt16(listLenPos, (ushort)(extLen - 2));
        }

        public static void WriteSupportedVersions(ref TlsSpanWriter writer, ushort[] versions)
        {
            writer.WriteUInt16BigEndian(0x002b);
            writer.WriteUInt16BigEndian((ushort)(versions.Length * 2 + 1));
            writer.WriteByte((byte)(versions.Length * 2));
            foreach (var v in versions) writer.WriteUInt16BigEndian(v);
        }

        public static void WriteSupportedGroups(ref TlsSpanWriter writer, ushort[] groups)
        {
            writer.WriteUInt16BigEndian(0x000a);
            writer.WriteUInt16BigEndian((ushort)(groups.Length * 2 + 2));
            writer.WriteUInt16BigEndian((ushort)(groups.Length * 2));
            foreach (var g in groups) writer.WriteUInt16BigEndian(g);
        }

        public static void WriteSignatureAlgorithms(ref TlsSpanWriter writer, ushort[] schemes)
        {
            writer.WriteUInt16BigEndian(0x000d);
            writer.WriteUInt16BigEndian((ushort)(schemes.Length * 2 + 2));
            writer.WriteUInt16BigEndian((ushort)(schemes.Length * 2));
            foreach (var s in schemes) writer.WriteUInt16BigEndian(s);
        }

        public static void WriteAlpn(ref TlsSpanWriter writer, string[] protocols)
        {
            writer.WriteUInt16BigEndian(0x0010);
            int startPos = writer.Position;
            writer.WriteUInt16BigEndian(0);
            
            int listLenPos = writer.Position;
            writer.WriteUInt16BigEndian(0);
            
            foreach (var p in protocols)
            {
                byte[] pBytes = Encoding.ASCII.GetBytes(p);
                writer.WriteByte((byte)pBytes.Length);
                writer.WriteBytes(pBytes);
            }
            
            int extLen = writer.Position - startPos - 2;
            writer.BackpatchUInt16(startPos, (ushort)extLen);
            writer.BackpatchUInt16(listLenPos, (ushort)(extLen - 2));
        }

        public static void WriteKeyShare(ref TlsSpanWriter writer, TlsKeyShareEntry[] entries)
        {
            writer.WriteUInt16BigEndian(0x0033);
            int startPos = writer.Position;
            writer.WriteUInt16BigEndian(0);
            
            int listLenPos = writer.Position;
            writer.WriteUInt16BigEndian(0);
            
            foreach (var entry in entries)
            {
                writer.WriteUInt16BigEndian(entry.Group);
                writer.WriteUInt16BigEndian((ushort)entry.PublicKey.Length);
                writer.WriteBytes(entry.PublicKey);
            }
            
            int extLen = writer.Position - startPos - 2;
            writer.BackpatchUInt16(startPos, (ushort)extLen);
            writer.BackpatchUInt16(listLenPos, (ushort)(extLen - 2));
        }

        public static void WritePskKeyExchangeModes(ref TlsSpanWriter writer, byte[] modes)
        {
            writer.WriteUInt16BigEndian(0x002d);
            writer.WriteUInt16BigEndian((ushort)(modes.Length + 1));
            writer.WriteByte((byte)modes.Length);
            writer.WriteBytes(modes);
        }

        public static void WriteEcPointFormats(ref TlsSpanWriter writer)
        {
            writer.WriteUInt16BigEndian(0x000b);
            writer.WriteUInt16BigEndian(2);
            writer.WriteByte(1);
            writer.WriteByte(0);
        }

        public static void WriteStatusRequest(ref TlsSpanWriter writer)
        {
            writer.WriteUInt16BigEndian(0x0005);
            writer.WriteUInt16BigEndian(5);
            writer.WriteByte(1);
            writer.WriteUInt16BigEndian(0);
            writer.WriteUInt16BigEndian(0);
        }

        public static void WritePadding(ref TlsSpanWriter writer, int paddingSize)
        {
            writer.WriteUInt16BigEndian(0x0015);
            writer.WriteUInt16BigEndian((ushort)paddingSize);
            Span<byte> zeros = stackalloc byte[paddingSize];
            zeros.Clear();
            writer.WriteBytes(zeros);
        }
        
        public static void WriteEmptyGrease(ref TlsSpanWriter writer, ushort type)
        {
            writer.WriteUInt16BigEndian(type);
            writer.WriteUInt16BigEndian(0);
        }
    }
}
";
            context.AddSource("TlsExtensionSerializer.g.cs", SourceText.From(extSource, Encoding.UTF8));
        }
    }
}
