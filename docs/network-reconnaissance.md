# Firewalking and raw network reconnaissance

The C# network layer lives in [`RawIp/`](../src/probe.Core/RawIp), [`FirewalkChecker`](../src/probe.Core/Reconnaissance/FirewalkChecker.cs), and the raw IP checkers in [`Offensive/`](../src/probe.Core/Offensive). These are active IPv4 probes. They observe route and packet-filter behavior; they do not establish that traffic evaded a firewall or IDS.

## Firewalking model

[`FirewalkChecker.Trace`](../src/probe.Core/Reconnaissance/FirewalkChecker.cs) sends TCP SYN, UDP, or ICMP echo packets with successive TTL values. It records an ICMP time-exceeded response as a hop, an ICMP unreachable or echo reply as a target response, and a timeout as filtered. The probe is crafted by `BuildProbe`; [`RawIpSocket`](../src/probe.Core/RawIp/RawIpSocket.cs) sends it and receives ICMP. On Windows the sending socket sets the effective TTL.

The port-ACL methods try to infer what a gateway forwards:

| C# method | Input and behavior | Result |
| --- | --- | --- |
| `FirewalkPortSweep(host, ports, ...)` | Traces a host, chooses the last responding intermediate hop as gateway, then probes each port. | `FirewalkAclResult` with gateway and per-port status. |
| `Firewalk(gateway, target, ports, ...)` | Uses an explicit gateway and downstream target; traces the gateway unless a distance is supplied. | The same per-port result model. |
| `TraceEncapsulated(host, ...)` | Wraps an inner TTL-limited ICMP echo in IP-in-IP or GRE with a high outer TTL. | A hop trace for the encapsulated packet path. |
| `SpeculateRoutes(host, ...)` | Tries each local IPv4 address as a raw-socket source and compares observed paths with `CompareSpeculatedPaths`. | Candidate routes and divergence signals. |
| `ProtocolSweep(host, protocols, ...)` | Sends an IPv4 probe for each selected protocol number. | ICMP-derived `closed`, `filtered`, `open`, or `open|filtered` statuses. |

For a C# caller, `FirewalkResult.Hops` contains the TTL, responder address, ICMP type/code, elapsed time, and `FirewalkHopKind` for each step. `ErrorMessage` reports setup or send failures. For example:

```csharp
using System;
using probe.Core.Reconnaissance;

FirewalkResult trace = FirewalkChecker.Trace(
    "example.com", 443, FirewalkProbeKind.TcpSyn, maxHops: 16);

if (trace.ErrorMessage.Length > 0)
    Console.WriteLine(trace.ErrorMessage);
else
    foreach (FirewalkHop hop in trace.Hops)
        Console.WriteLine($"TTL {hop.Ttl}: {hop.Kind} {hop.ResponderIp}");
```

`Trace` sends packets; it requires an elevated raw socket on Windows. The `Filtered` hop kind records a timeout, not a confirmed filter decision. The gateway sweeps return `FirewalkAclResult.Items` with one `FirewalkAclItem` per requested port.

PowerShell exposes these as `Invoke-TlsFirewalk`, `Invoke-TlsFirewalkPortSweep`, `Invoke-TlsFirewalkAcl`, `Invoke-TlsEncapsulatedFirewalk`, `Invoke-TlsSpeculativeRoute`, and `Invoke-TlsProtocolSweep` in [`probeEngine.psm1`](../probeEngine.psm1). The separate [`Trace-RouteBreak.ps1`](../Trace-RouteBreak.ps1) also runs native commands and, when requested, external Nmap/Nping; its output is not solely from the C# firewalk implementation.

## Other packet capabilities

- [`ProbeTransport`](../src/probe.Core/RawIp/ProbeTransport.cs) constructs ICMP echo, TCP SYN, or UDP probes for their respective IP protocol numbers. Other numbers receive a minimal payload.
- [`EncapsulationProber`](../src/probe.Core/Offensive/EncapsulationProber.cs) builds IP-in-IP, GRE, and IPv6-in-IPv4 packets. `BuildForHost` constructs packets; `Probe` sends them and records a response or timeout.
- [`ProtocolFuzzer`](../src/probe.Core/Offensive/ProtocolFuzzer.cs) creates deterministic IPv4 header variants: bad checksum, reserved flag, fragment offset, and TTL/ID/DSCP changes. `GenerateForHost` constructs variants; `Fuzz` transmits them. These are packet-behavior probes, not a claim of stealth.
- [`SpoofedSender`](../src/probe.Core/RawIp/SpoofedSender.cs) builds an Ethernet frame with caller-selected source IP and MAC and can inject it through [`PacketCaptureInjection`](../src/probe.Core/RawIp/PacketCaptureInjection.cs). Injection needs an available Npcap driver and privileges. The result reports send status, not downstream delivery; replies to a spoofed source ordinarily take another route.

## Interpretation limits

**The current gateway ACL statuses are provisional.** `FirewalkPortSweep` and `Firewalk` send probes with a TTL equal to the gateway's hop distance. Traditional firewalking uses a TTL **one hop beyond** the gateway: a time-exceeded reply from the downstream hop then indicates that the gateway forwarded the packet. A time-exceeded reply at the gateway's own hop cannot establish forwarding. Therefore, do not read the current `forwarded` label as proof that a gateway allowed a port. See the [firewalk manual](https://manpages.ubuntu.com/manpages/noble/man8/firewalk.8.html) for the TTL method.

The ACL methods label silence `blocked`, but a timeout can also result from packet loss, routing, ICMP suppression or rate limiting, and target behavior. `Trace` and the ACL methods read one ICMP response per send without checking its quoted original packet against that specific probe. The protocol sweep checks the quoted destination and protocol for ICMP errors, but does not match a per-probe identifier or port. Its result can still be ambiguous on a busy path. The raw ICMP receiver does not observe TCP RSTs.

Encapsulation responses depend on a device actually handling the outer protocol and, for the inner TTL experiment, decapsulating it. A timeout alone does not identify a particular middlebox decision. Local tests in [`tests/probe.Core.Checks/Program.cs`](../tests/probe.Core.Checks/Program.cs) check packet construction/classification and optional loopback sending; they do not validate multi-hop gateway ACL inference.
