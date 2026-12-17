using System;

namespace probe.Core.Workflow
{
    public enum TlsActionKind
    {
        /// <summary>Send raw bytes over the connection.</summary>
        SendBytes,
        /// <summary>Apply a <see cref="TlsByteMutation"/> to a record and send the result.</summary>
        MutateAndSend,
        /// <summary>Read a single TLS record and store it in the session state.</summary>
        ReceiveRecord,
        /// <summary>Read a single record; on read-timeout mark the state instead of failing (for "observe or timeout" probes).</summary>
        ReceiveRecordOrTimeout,
        /// <summary>Read until a ServerHello, HelloRetryRequest, or Alert, then parse and store it.</summary>
        ReceiveUntilServerHello,
        /// <summary>Read until a ServerHello/Alert, then assert the alert code matches <see cref="ExpectedAlert"/>.</summary>
        ExpectAlert
    }

    /// <summary>A single declarative step in a TLS workflow (TLS-Attacker WorkflowTrace-style).</summary>
    public sealed class TlsAction
    {
        public TlsActionKind Kind { get; init; }
        public byte[] Data { get; init; } = Array.Empty<byte>();
        public TlsByteMutation? Mutation { get; init; }
        public byte ExpectedAlert { get; init; }
        public string Description { get; init; } = string.Empty;

        public static TlsAction SendBytes(byte[] bytes, string description = "") =>
            new() { Kind = TlsActionKind.SendBytes, Data = bytes, Description = description };

        public static TlsAction MutateAndSend(byte[] record, TlsByteMutation mutation, string description = "") =>
            new() { Kind = TlsActionKind.MutateAndSend, Data = record, Mutation = mutation, Description = description };

        public static TlsAction ReceiveRecord(string description = "") =>
            new() { Kind = TlsActionKind.ReceiveRecord, Description = description };

        public static TlsAction ReceiveRecordOrTimeout(string description = "") =>
            new() { Kind = TlsActionKind.ReceiveRecordOrTimeout, Description = description };

        public static TlsAction ReceiveUntilServerHello(string description = "") =>
            new() { Kind = TlsActionKind.ReceiveUntilServerHello, Description = description };

        public static TlsAction ExpectAlert(byte code, string description = "") =>
            new() { Kind = TlsActionKind.ExpectAlert, ExpectedAlert = code, Description = description };
    }
}
