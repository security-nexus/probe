<#
Trace-RouteBreak.ps1

Purpose:
  Collect comparable route diagnostics for a target address/domain on and off VPN.
  Includes advanced protocol sweeping and firewalking capabilities to detect
  stateful firewalls, protocol filters, and VPN boundary drops.

Examples:
  # Basic Off VPN
  .\Trace-RouteBreak.ps1 -Target 203.0.113.10 -RunLabel offvpn -TcpPorts 443,80,3389 -Deep

  # Advanced Off VPN with Firewalking and Protocol Sweeps
  .\Trace-RouteBreak.ps1 -Target 1.2.3.4 -RunLabel offvpn -Deep -UseNmap -UseNping -ProtocolSweep -Firewalk -TcpPorts 443,80,179,3389
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$Target,

    [string]$RunLabel = "run",

    [int[]]$TcpPorts = @(443, 80, 3389),

    [int[]]$UdpPorts = @(33434, 53),

    [string]$OutRoot = ".\RouteBreak",

    [int]$MaxHops = 30,

    [switch]$Deep,

    [switch]$UseNmap,

    [switch]$UseNping,

    [switch]$ProtocolSweep,
    
    [switch]$Firewalk,
    
    [switch]$UseNativeEngine,
    
    [int[]]$IpProtocols = @(1, 4, 6, 17, 41, 47, 50, 51, 89, 94, 112, 115, 132, 137),
    
    [int[]]$FirewalkTcpPorts = @(80, 443, 22, 25, 53, 179, 3389),
    
    [int[]]$FirewalkUdpPorts = @(53, 123, 443, 500, 4500, 33434)
)

$ErrorActionPreference = "Continue"

function New-SafeName {
    param([string]$Value)
    return (($Value -replace '^\s+|\s+$','') -replace '[^\w\.\-]+','_')
}

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($id)
    return $principal.IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)
}

function Export-JsonFile {
    param(
        [Parameter(Mandatory)] [object]$Object,
        [Parameter(Mandatory)] [string]$Path,
        [int]$Depth = 12
    )

    try {
        $Object | ConvertTo-Json -Depth $Depth | Set-Content -Path $Path -Encoding UTF8
    }
    catch {
        "JSON export failed: $($_.Exception.Message)" | Set-Content -Path $Path -Encoding UTF8
    }
}

function Invoke-External {
    param(
        [Parameter(Mandatory)] [string]$FilePath,
        [Parameter(Mandatory)] [string[]]$Arguments,
        [Parameter(Mandatory)] [string]$OutFile
    )

    $display = $FilePath + " " + (($Arguments | ForEach-Object {
        if ($_ -match '\s') { '"' + ($_ -replace '"','\"') + '"' } else { $_ }
    }) -join " ")

    "# $display" | Set-Content -Path $OutFile -Encoding UTF8

    try {
        & $FilePath @Arguments 2>&1 | Tee-Object -FilePath $OutFile -Append | Out-Null
    }
    catch {
        "ERROR: $($_.Exception.Message)" | Add-Content -Path $OutFile -Encoding UTF8
    }
}

function Get-TargetHost {
    param([string]$TargetValue)

    try {
        if ($TargetValue -match '^[a-zA-Z][a-zA-Z0-9+\-.]*://') {
            $uri = [Uri]$TargetValue
            return $uri.DnsSafeHost.Trim('[', ']')
        }
    }
    catch {}

    return $TargetValue.Trim().Trim('[', ']')
}

function Resolve-TargetAddresses {
    param([string]$HostNameOrAddress)

    $ipObj = [System.Net.IPAddress]::None
    if ([System.Net.IPAddress]::TryParse($HostNameOrAddress, [ref]$ipObj)) {
        $family = if ($ipObj.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork) { "IPv4" } else { "IPv6" }
        return @([pscustomobject]@{
            Input  = $HostNameOrAddress
            Host   = $HostNameOrAddress
            Type   = $family
            IP     = $ipObj.IPAddressToString
        })
    }

    $records = @()

    foreach ($type in @("A", "AAAA")) {
        try {
            $records += Resolve-DnsName -Name $HostNameOrAddress -Type $type -ErrorAction Stop |
                Where-Object { $_.IPAddress } |
                ForEach-Object {
                    [pscustomobject]@{
                        Input = $HostNameOrAddress
                        Host  = $_.Name
                        Type  = $_.Type
                        IP    = $_.IPAddress
                    }
                }
        }
        catch {
            $records += [pscustomobject]@{
                Input = $HostNameOrAddress
                Host  = $HostNameOrAddress
                Type  = $type
                IP    = $null
                Error = $_.Exception.Message
            }
        }
    }

    return $records | Where-Object { $_.IP } | Sort-Object Type, IP -Unique
}

function Test-TcpPortFast {
    param(
        [string]$IPAddress,
        [int]$Port,
        [int]$TimeoutMs = 3000
    )

    $client = [Net.Sockets.TcpClient]::new()
    $sw = [Diagnostics.Stopwatch]::StartNew()

    try {
        $async = $client.BeginConnect($IPAddress, $Port, $null, $null)

        if (-not $async.AsyncWaitHandle.WaitOne($TimeoutMs, $false)) {
            $client.Close()
            $sw.Stop()
            return [pscustomobject]@{
                IP        = $IPAddress
                Port      = $Port
                Result    = "Timeout"
                ElapsedMs = $sw.ElapsedMilliseconds
                Error     = $null
            }
        }

        $client.EndConnect($async)
        $sw.Stop()

        return [pscustomobject]@{
            IP        = $IPAddress
            Port      = $Port
            Result    = "Connected"
            ElapsedMs = $sw.ElapsedMilliseconds
            Error     = $null
        }
    }
    catch {
        $sw.Stop()
        return [pscustomobject]@{
            IP        = $IPAddress
            Port      = $Port
            Result    = "Failed"
            ElapsedMs = $sw.ElapsedMilliseconds
            Error     = $_.Exception.Message
        }
    }
    finally {
        try { $client.Dispose() } catch {}
    }
}

function Invoke-IcmpTtlTrace {
    param(
        [string]$IPAddress,
        [int]$MaxHops = 30,
        [int]$TimeoutMs = 3000
    )

    $ping = [Net.NetworkInformation.Ping]::new()
    $buffer = New-Object byte[] 32
    $results = New-Object System.Collections.Generic.List[object]

    for ($ttl = 1; $ttl -le $MaxHops; $ttl++) {
        $options = [Net.NetworkInformation.PingOptions]::new($ttl, $false)

        try {
            $reply = $ping.Send($IPAddress, $TimeoutMs, $buffer, $options)

            $obj = [pscustomobject]@{
                Hop       = $ttl
                Status    = $reply.Status.ToString()
                Address   = if ($reply.Address) { $reply.Address.IPAddressToString } else { $null }
                RoundTrip = if ($reply.RoundtripTime -ge 0) { $reply.RoundtripTime } else { $null }
            }

            $results.Add($obj)

            if ($reply.Status -eq [Net.NetworkInformation.IPStatus]::Success) {
                break
            }
        }
        catch {
            $results.Add([pscustomobject]@{
                Hop       = $ttl
                Status    = "Exception"
                Address   = $null
                RoundTrip = $null
                Error     = $_.Exception.Message
            })
        }
    }

    $ping.Dispose()
    return $results
}

function Test-PathMtuDf {
    param(
        [string]$IPAddress,
        [int]$MinPayload = 1200,
        [int]$MaxPayload = 1472,
        [int]$TimeoutMs = 2000
    )

    $ipObj = [System.Net.IPAddress]::None
    if (-not [System.Net.IPAddress]::TryParse($IPAddress, [ref]$ipObj)) {
        return @([pscustomobject]@{
            IP     = $IPAddress
            Result = "Skipped"
            Reason = "Not an IP address"
        })
    }

    if ($ipObj.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork) {
        return @([pscustomobject]@{
            IP     = $IPAddress
            Result = "Skipped"
            Reason = "DF payload sweep is IPv4-focused"
        })
    }

    $ping = [Net.NetworkInformation.Ping]::new()
    $results = New-Object System.Collections.Generic.List[object]

    $lo = $MinPayload
    $hi = $MaxPayload
    $best = $null

    while ($lo -le $hi) {
        $mid = [int][Math]::Floor(($lo + $hi) / 2)
        $buffer = New-Object byte[] $mid
        $options = [Net.NetworkInformation.PingOptions]::new(64, $true)

        try {
            $reply = $ping.Send($IPAddress, $TimeoutMs, $buffer, $options)
            $status = $reply.Status.ToString()

            $results.Add([pscustomobject]@{
                IP          = $IPAddress
                PayloadSize = $mid
                Status      = $status
                Address     = if ($reply.Address) { $reply.Address.IPAddressToString } else { $null }
                RoundTrip   = if ($reply.RoundtripTime -ge 0) { $reply.RoundtripTime } else { $null }
            })

            if ($status -eq "Success") {
                $best = $mid
                $lo = $mid + 1
            }
            else {
                $hi = $mid - 1
            }
        }
        catch {
            $results.Add([pscustomobject]@{
                IP          = $IPAddress
                PayloadSize = $mid
                Status      = "Exception"
                Error       = $_.Exception.Message
            })
            $hi = $mid - 1
        }
    }

    $results.Add([pscustomobject]@{
        IP          = $IPAddress
        PayloadSize = $best
        Status      = "BestSuccessfulPayload"
        Note        = if ($best) { "Approx IPv4 path MTU is payload + 28 bytes. Example: $best + 28 = $($best + 28)" } else { "No successful DF ICMP payload found; host may block ICMP." }
    })

    $ping.Dispose()
    return $results
}

function Invoke-NativeRouteEngine {
    param(
        [string]$IPAddress,
        [string]$OutDir,
        [string]$IpSafe,
        [int]$TimeoutMs = 2000
    )

    $modulePath = Join-Path $PSScriptRoot "probeEngine.psm1"
    try {
        if (Test-Path $modulePath) {
            Import-Module $modulePath -Force -ErrorAction Stop
        }
    }
    catch {}

    if (-not (Get-Command Invoke-TlsFirewalk -ErrorAction SilentlyContinue)) {
        "Native engine unavailable: probeEngine.psm1 could not be imported." |
            Set-Content -Path (Join-Path $OutDir "$IpSafe-native-engine-unavailable.txt") -Encoding UTF8
        return
    }

    # Native TTL-gate traceroute (TCP SYN + UDP) — replaces nping/tracert for the probe path.
    foreach ($probe in @('Udp', 'TcpSyn')) {
        try {
            $fw = Invoke-TlsFirewalk -TargetHost $IPAddress -Port 443 -ProbeKind $probe -MaxHops 30 -TimeoutMs $TimeoutMs
            $fw | ConvertTo-Json -Depth 6 |
                Set-Content -Path (Join-Path $OutDir "$IpSafe-native-firewalk-$probe.json") -Encoding UTF8
        }
        catch {
            "Firewalk ($probe) failed: $($_.Exception.Message)" |
                Set-Content -Path (Join-Path $OutDir "$IpSafe-native-firewalk-$probe-error.txt") -Encoding UTF8
        }
    }

    # Native raw IP-protocol sweep — replaces nmap -sO.
    try {
        $sweep = Invoke-TlsProtocolSweep -TargetHost $IPAddress -TimeoutMs $TimeoutMs
        $sweep | ConvertTo-Json -Depth 6 |
            Set-Content -Path (Join-Path $OutDir "$IpSafe-native-protocol-sweep.json") -Encoding UTF8
        if ($sweep.Results) {
            $sweep.Results | Export-Csv -NoTypeInformation -Path (Join-Path $OutDir "$IpSafe-native-protocol-sweep.csv") -Encoding UTF8
        }
    }
    catch {
        "Protocol sweep failed: $($_.Exception.Message)" |
            Set-Content -Path (Join-Path $OutDir "$IpSafe-native-protocol-sweep-error.txt") -Encoding UTF8
    }
}

$hostTarget = Get-TargetHost -TargetValue $Target
$safeTarget = New-SafeName $hostTarget
$timestamp = Get-Date -Format "yyyyMMdd-HHmmss"
$outDir = Join-Path $OutRoot "$safeTarget-$RunLabel-$timestamp"
New-Item -ItemType Directory -Force -Path $outDir | Out-Null

Start-Transcript -Path (Join-Path $outDir "transcript.txt") -Force | Out-Null

Write-Host "Target: $Target"
Write-Host "Host/address: $hostTarget"
Write-Host "Output: $outDir"
Write-Host "Admin: $(Test-IsAdmin)"

$runInfo = [pscustomobject]@{
    Target              = $Target
    Host                = $hostTarget
    RunLabel            = $RunLabel
    TimestampLocal      = (Get-Date).ToString("o")
    ComputerName        = $env:COMPUTERNAME
    UserName            = "$env:USERDOMAIN\$env:USERNAME"
    IsAdmin             = Test-IsAdmin
    PowerShellVersion   = $PSVersionTable.PSVersion.ToString()
    OS                  = (Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber, OSArchitecture)
}

Export-JsonFile -Object $runInfo -Path (Join-Path $outDir "run-info.json")

try {
    $publicIp = Invoke-RestMethod -Uri "https://api.ipify.org?format=json" -TimeoutSec 5
    Export-JsonFile -Object $publicIp -Path (Join-Path $outDir "public-ip.json")
}
catch {
    @{ Error = $_.Exception.Message } | ConvertTo-Json | Set-Content -Path (Join-Path $outDir "public-ip-error.json") -Encoding UTF8
}

try {
    Get-NetAdapter |
        Select-Object Name, InterfaceDescription, Status, MacAddress, LinkSpeed, ifIndex |
        Export-Csv -NoTypeInformation -Path (Join-Path $outDir "netadapters.csv") -Encoding UTF8
}
catch {}

try {
    Get-NetIPConfiguration |
        Select-Object InterfaceAlias, InterfaceIndex, InterfaceDescription, NetProfile, IPv4Address, IPv6Address, IPv4DefaultGateway, IPv6DefaultGateway, DNSServer |
        Export-Clixml -Path (Join-Path $outDir "netipconfiguration.clixml")
}
catch {}

try {
    Get-NetIPInterface |
        Select-Object InterfaceAlias, InterfaceIndex, AddressFamily, ConnectionState, Dhcp, NlMtu, InterfaceMetric |
        Export-Csv -NoTypeInformation -Path (Join-Path $outDir "netipinterface.csv") -Encoding UTF8
}
catch {}

try {
    Get-NetRoute |
        Select-Object AddressFamily, DestinationPrefix, NextHop, RouteMetric, InterfaceMetric, InterfaceAlias, ifIndex, PolicyStore, Protocol |
        Sort-Object AddressFamily, DestinationPrefix, RouteMetric, InterfaceMetric |
        Export-Csv -NoTypeInformation -Path (Join-Path $outDir "netroutes.csv") -Encoding UTF8
}
catch {}

$resolved = Resolve-TargetAddresses -HostNameOrAddress $hostTarget
$resolved | Export-Csv -NoTypeInformation -Path (Join-Path $outDir "resolved-targets.csv") -Encoding UTF8
Export-JsonFile -Object $resolved -Path (Join-Path $outDir "resolved-targets.json")

try {
    Resolve-DnsName -Name $hostTarget -ErrorAction Stop |
        Export-Clixml -Path (Join-Path $outDir "resolve-dnsname-all.clixml")
}
catch {
    "Resolve-DnsName failed: $($_.Exception.Message)" | Set-Content -Path (Join-Path $outDir "resolve-dnsname-error.txt") -Encoding UTF8
}

foreach ($entry in $resolved) {
    $ip = $entry.IP
    $ipSafe = New-SafeName $ip
    $family = $entry.Type

    Write-Host ""
    Write-Host "=== Collecting target IP $ip / $family ==="

    try {
        Find-NetRoute -RemoteIPAddress $ip -ErrorAction Stop |
            Select-Object IPAddress, InterfaceIndex, InterfaceAlias, SourceAddress, NetRoute, RouteMetric, InterfaceMetric |
            Export-Clixml -Path (Join-Path $outDir "$ipSafe-find-netroute.clixml")
    }
    catch {
        "Find-NetRoute failed for ${ip}: $($_.Exception.Message)" |
            Set-Content -Path (Join-Path $outDir "$ipSafe-find-netroute-error.txt") -Encoding UTF8
    }

    try {
        Test-NetConnection -ComputerName $ip -InformationLevel Detailed |
            Export-Clixml -Path (Join-Path $outDir "$ipSafe-test-netconnection-basic.clixml")
    }
    catch {
        "Test-NetConnection basic failed for ${ip}: $($_.Exception.Message)" |
            Set-Content -Path (Join-Path $outDir "$ipSafe-test-netconnection-basic-error.txt") -Encoding UTF8
    }

    try {
        Test-NetConnection -ComputerName $ip -TraceRoute -InformationLevel Detailed |
            Export-Clixml -Path (Join-Path $outDir "$ipSafe-test-netconnection-traceroute.clixml")
    }
    catch {
        "Test-NetConnection traceroute failed for ${ip}: $($_.Exception.Message)" |
            Set-Content -Path (Join-Path $outDir "$ipSafe-test-netconnection-traceroute-error.txt") -Encoding UTF8
    }

    $tcpResults = foreach ($port in $TcpPorts) {
        Test-TcpPortFast -IPAddress $ip -Port $port -TimeoutMs 3000

        try {
            Test-NetConnection -ComputerName $ip -Port $port -InformationLevel Detailed |
                Export-Clixml -Path (Join-Path $outDir "$ipSafe-test-netconnection-port-$port.clixml")
        }
        catch {
            "Test-NetConnection port $port failed for ${ip}: $($_.Exception.Message)" |
                Set-Content -Path (Join-Path $outDir "$ipSafe-test-netconnection-port-$port-error.txt") -Encoding UTF8
        }
    }

    $tcpResults |
        Export-Csv -NoTypeInformation -Path (Join-Path $outDir "$ipSafe-tcp-probes.csv") -Encoding UTF8

    $traceArgs = if ($family -eq "AAAA" -or $family -eq "IPv6") {
        @("-d", "-6", "-w", "1000", "-h", "$MaxHops", $ip)
    }
    else {
        @("-d", "-4", "-w", "1000", "-h", "$MaxHops", $ip)
    }

    Invoke-External -FilePath "tracert.exe" -Arguments $traceArgs -OutFile (Join-Path $outDir "$ipSafe-tracert.txt")

    Invoke-IcmpTtlTrace -IPAddress $ip -MaxHops $MaxHops |
        Export-Csv -NoTypeInformation -Path (Join-Path $outDir "$ipSafe-icmp-ttl-trace.csv") -Encoding UTF8

    if ($UseNativeEngine) {
        Invoke-NativeRouteEngine -IPAddress $ip -OutDir $outDir -IpSafe $ipSafe
    }

    if ($Deep) {
        if ($family -eq "A" -or $family -eq "IPv4") {
            Test-PathMtuDf -IPAddress $ip |
                Export-Csv -NoTypeInformation -Path (Join-Path $outDir "$ipSafe-mtu-df-sweep.csv") -Encoding UTF8

            Invoke-External -FilePath "pathping.exe" `
                -Arguments @("-n", "-4", "-w", "1000", "-q", "10", "-h", "$MaxHops", $ip) `
                -OutFile (Join-Path $outDir "$ipSafe-pathping.txt")
        }
        else {
            Invoke-External -FilePath "pathping.exe" `
                -Arguments @("-n", "-6", "-w", "1000", "-q", "10", "-h", "$MaxHops", $ip) `
                -OutFile (Join-Path $outDir "$ipSafe-pathping.txt")
        }
    }

    if ($UseNmap) {
        $nmap = Get-Command "nmap.exe" -ErrorAction SilentlyContinue
        if ($nmap) {
            $ports = (($TcpPorts | Sort-Object -Unique) -join ",")

            Invoke-External -FilePath $nmap.Source `
                -Arguments @("-Pn", "-n", "--reason", "--traceroute", "-p", $ports, "-oA", (Join-Path $outDir "$ipSafe-nmap"), $ip) `
                -OutFile (Join-Path $outDir "$ipSafe-nmap-console.txt")

            if ($Deep) {
                Invoke-External -FilePath $nmap.Source `
                    -Arguments @("-Pn", "-n", "--reason", "--traceroute", "--packet-trace", "-p", $ports, "-oA", (Join-Path $outDir "$ipSafe-nmap-packettrace"), $ip) `
                    -OutFile (Join-Path $outDir "$ipSafe-nmap-packettrace-console.txt")
            }
            
            # ----------------------------------------------------
            # ADDED: Protocol Sweep
            # ----------------------------------------------------
            if ($ProtocolSweep) {
                $protoList = (($IpProtocols | Sort-Object -Unique) -join ",")

                Invoke-External -FilePath $nmap.Source `
                    -Arguments @(
                        "-Pn",
                        "-n",
                        "--reason",
                        "--traceroute",
                        "-sO",
                        "-p", $protoList,
                        "-oA", (Join-Path $outDir "$ipSafe-nmap-ip-protocol-scan"),
                        $ip
                    ) `
                    -OutFile (Join-Path $outDir "$ipSafe-nmap-ip-protocol-scan-console.txt")
            }

            # ----------------------------------------------------
            # ADDED: Firewalk (Nmap)
            # ----------------------------------------------------
            if ($Firewalk) {
                $tcpList = (($FirewalkTcpPorts | Sort-Object -Unique) -join ",")
                $udpList = (($FirewalkUdpPorts | Sort-Object -Unique) -join ",")

                # TCP SYN-oriented firewall/path behavior.
                Invoke-External -FilePath $nmap.Source `
                    -Arguments @(
                        "-Pn",
                        "-n",
                        "-sS",
                        "--reason",
                        "--traceroute",
                        "-p", $tcpList,
                        "-oA", (Join-Path $outDir "$ipSafe-nmap-tcp-firewalkish"),
                        $ip
                    ) `
                    -OutFile (Join-Path $outDir "$ipSafe-nmap-tcp-firewalkish-console.txt")

                # TCP ACK-oriented behavior. Useful for stateful ACL inference.
                Invoke-External -FilePath $nmap.Source `
                    -Arguments @(
                        "-Pn",
                        "-n",
                        "-sA",
                        "--reason",
                        "--traceroute",
                        "-p", $tcpList,
                        "-oA", (Join-Path $outDir "$ipSafe-nmap-ack-firewalkish"),
                        $ip
                    ) `
                    -OutFile (Join-Path $outDir "$ipSafe-nmap-ack-firewalkish-console.txt")

                # UDP behavior, including QUIC/IPsec-ish ports.
                Invoke-External -FilePath $nmap.Source `
                    -Arguments @(
                        "-Pn",
                        "-n",
                        "-sU",
                        "--reason",
                        "--traceroute",
                        "-p", $udpList,
                        "-oA", (Join-Path $outDir "$ipSafe-nmap-udp-firewalkish"),
                        $ip
                    ) `
                    -OutFile (Join-Path $outDir "$ipSafe-nmap-udp-firewalkish-console.txt")
            }
        }
        else {
            "nmap.exe not found in PATH." | Set-Content -Path (Join-Path $outDir "$ipSafe-nmap-not-found.txt") -Encoding UTF8
        }
    }

    if ($UseNping) {
        $nping = Get-Command "nping.exe" -ErrorAction SilentlyContinue
        if ($nping) {
            if ($family -eq "A" -or $family -eq "IPv4") {
                
                # Base Nping Logic
                Invoke-External -FilePath $nping.Source `
                    -Arguments @("--traceroute", "-c", "1", "--icmp", $ip) `
                    -OutFile (Join-Path $outDir "$ipSafe-nping-icmp-traceroute.txt")

                foreach ($port in ($TcpPorts | Sort-Object -Unique)) {
                    Invoke-External -FilePath $nping.Source `
                        -Arguments @("--traceroute", "-c", "1", "--tcp", "-p", "$port", "--flags", "syn", $ip) `
                        -OutFile (Join-Path $outDir "$ipSafe-nping-tcp-$port-traceroute.txt")
                }

                foreach ($port in ($UdpPorts | Sort-Object -Unique)) {
                    Invoke-External -FilePath $nping.Source `
                        -Arguments @("--traceroute", "-c", "1", "--udp", "-p", "$port", $ip) `
                        -OutFile (Join-Path $outDir "$ipSafe-nping-udp-$port-traceroute.txt")
                }

                # ----------------------------------------------------
                # ADDED: Firewalk (Nping)
                # ----------------------------------------------------
                if ($Firewalk) {
                    foreach ($port in ($FirewalkTcpPorts | Sort-Object -Unique)) {
                        Invoke-External -FilePath $nping.Source `
                            -Arguments @(
                                "--traceroute",
                                "-c", "1",
                                "--tcp",
                                "--flags", "syn",
                                "-p", "$port",
                                $ip
                            ) `
                            -OutFile (Join-Path $outDir "$ipSafe-nping-firewalk-tcp-syn-$port-traceroute.txt")

                        Invoke-External -FilePath $nping.Source `
                            -Arguments @(
                                "--traceroute",
                                "-c", "1",
                                "--tcp",
                                "--flags", "ack",
                                "-p", "$port",
                                $ip
                            ) `
                            -OutFile (Join-Path $outDir "$ipSafe-nping-firewalk-tcp-ack-$port-traceroute.txt")
                    }

                    foreach ($port in ($FirewalkUdpPorts | Sort-Object -Unique)) {
                        Invoke-External -FilePath $nping.Source `
                            -Arguments @(
                                "--traceroute",
                                "-c", "1",
                                "--udp",
                                "-p", "$port",
                                $ip
                            ) `
                            -OutFile (Join-Path $outDir "$ipSafe-nping-firewalk-udp-$port-traceroute.txt")
                    }

                    Invoke-External -FilePath $nping.Source `
                        -Arguments @(
                            "--traceroute",
                            "-c", "1",
                            "--icmp",
                            $ip
                        ) `
                        -OutFile (Join-Path $outDir "$ipSafe-nping-firewalk-icmp-traceroute.txt")
                }
            }
            else {
                "Nping alternate-packet traceroute in this script is IPv4-focused. Skipped for $ip." |
                    Set-Content -Path (Join-Path $outDir "$ipSafe-nping-ipv6-skipped.txt") -Encoding UTF8
            }
        }
        else {
            "nping.exe not found in PATH. It is usually installed with Nmap." |
                Set-Content -Path (Join-Path $outDir "$ipSafe-nping-not-found.txt") -Encoding UTF8
        }
    }
}

Stop-Transcript | Out-Null

Write-Host ""
Write-Host "Done. Output folder:"
Write-Host "  $outDir"
