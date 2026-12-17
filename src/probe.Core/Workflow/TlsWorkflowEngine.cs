using System;
using System.Collections.Generic;

namespace probe.Core.Workflow
{
    /// <summary>Mutable state accumulated while a workflow runs.</summary>
    public sealed class TlsSessionState
    {
        public List<byte[]> SentBytes { get; set; } = new();
        public List<TlsRawRecord> ReceivedRecords { get; set; } = new();
        public TlsProbeResult? ServerHello { get; set; }
        public byte LastAlertCode { get; set; }
        public string LastAlertDescription { get; set; } = string.Empty;
        /// <summary>True when the most recent ReceiveRecordOrTimeout step timed out rather than receiving a record.</summary>
        public bool LastReceiveTimedOut { get; set; }
    }

    /// <summary>Result of running a TLS workflow.</summary>
    public sealed class TlsWorkflowResult
    {
        public TlsSessionState State { get; set; } = new();
        /// <summary>True when every action completed without error.</summary>
        public bool Completed { get; set; }
        public int CompletedActions { get; set; }
        public string FailedActionDescription { get; set; } = string.Empty;
        public string ErrorMessage { get; set; } = string.Empty;
    }

    /// <summary>
    /// Executes a declarative list of <see cref="TlsAction"/> steps over a <see cref="TlsEngine.TlsConnection"/>,
    /// accumulating a <see cref="TlsSessionState"/>. This is the substrate for TLS-Attacker/tlsfuzzer-style
    /// workflows (CCS injection, record mutation, alert expectations) without touching
    /// <c>TlsEngine.PerformHandshake</c>.
    /// </summary>
    public static class TlsWorkflowEngine
    {
        public static TlsWorkflowResult Run(string host, int port, IReadOnlyList<TlsAction> actions, int timeoutMs = 5000)
        {
            var result = new TlsWorkflowResult();
            TlsEngine.TlsConnection? connection = null;
            try
            {
                connection = TlsEngine.TlsConnection.Connect(host, port, timeoutMs);

                foreach (TlsAction action in actions)
                {
                    try
                    {
                        Execute(action, connection, result.State);
                        result.CompletedActions++;
                    }
                    catch (Exception ex)
                    {
                        result.ErrorMessage = ex.Message;
                        result.FailedActionDescription = action.Description;
                        break;
                    }
                }

                result.Completed = result.CompletedActions == actions.Count;
            }
            catch (Exception ex)
            {
                result.ErrorMessage = ex.Message;
            }
            finally
            {
                connection?.Dispose();
            }

            return result;
        }

        private static void Execute(TlsAction action, TlsEngine.TlsConnection connection, TlsSessionState state)
        {
            switch (action.Kind)
            {
                case TlsActionKind.SendBytes:
                    connection.SendRaw(action.Data);
                    state.SentBytes.Add(action.Data);
                    break;

                case TlsActionKind.MutateAndSend:
                {
                    byte[] mutated = action.Mutation!(action.Data);
                    connection.SendRaw(mutated);
                    state.SentBytes.Add(mutated);
                    break;
                }

                case TlsActionKind.ReceiveRecord:
                {
                    TlsRawRecord? record = connection.ReadRawRecord();
                    if (record is not null)
                    {
                        state.ReceivedRecords.Add(record);
                    }

                    break;
                }

                case TlsActionKind.ReceiveRecordOrTimeout:
                {
                    try
                    {
                        TlsRawRecord? record = connection.ReadRawRecord();
                        state.LastReceiveTimedOut = false;
                        if (record is not null)
                        {
                            state.ReceivedRecords.Add(record);
                        }
                    }
                    catch (System.IO.IOException)
                    {
                        state.LastReceiveTimedOut = true;
                    }

                    break;
                }

                case TlsActionKind.ReceiveUntilServerHello:
                {
                    byte[] raw = connection.ReadUntilServerHello();
                    state.ServerHello = TlsEngine.ParseResponse(raw);
                    break;
                }

                case TlsActionKind.ExpectAlert:
                {
                    byte[] raw = connection.ReadUntilServerHello();
                    TlsProbeResult parsed = TlsEngine.ParseResponse(raw);
                    state.ServerHello = parsed;
                    state.LastAlertCode = parsed.AlertCode;
                    state.LastAlertDescription = parsed.AlertDescription;
                    if (parsed.AlertCode != action.ExpectedAlert)
                    {
                        throw new InvalidOperationException(
                            $"Expected alert {action.ExpectedAlert}, got {parsed.AlertCode} ({parsed.AlertDescription}).");
                    }

                    break;
                }
            }
        }
    }
}
