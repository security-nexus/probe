# probeEngine.psm1 - Reusable TLS Probing Engine Wrapper

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$dllPath = Join-Path $scriptDir "probe.Core.dll"

if ($PSVersionTable.PSEdition -ne 'Core' -or $PSVersionTable.PSVersion.Major -lt 7) {
    throw "probeEngine.psm1 requires PowerShell 7+ (pwsh). Windows PowerShell 5.1 cannot load the net8.0 probe.Core.dll."
}

if (-not (Test-Path $dllPath)) {
    Write-Warning "probe.Core.dll not found. Did you run build.ps1?"
} else {
    if (-not ([System.Type]::GetType("probe.Core.TlsEngine"))) {
        Add-Type -Path $dllPath -ErrorAction Stop
    }
}

function Copy-TlsProfile {
    param(
        [Parameter(Mandatory=$true)]
        [probe.Core.TlsProfile]$Profile
    )

    $clone = [probe.Core.TlsProfile]::new()
    $clone.Name = $Profile.Name
    $clone.CipherSuites = [ushort[]]@($Profile.CipherSuites)
    $clone.SupportedVersions = [ushort[]]@($Profile.SupportedVersions)
    $clone.SupportedGroups = [ushort[]]@($Profile.SupportedGroups)
    $clone.SignatureAlgorithms = [ushort[]]@($Profile.SignatureAlgorithms)
    $clone.Alpn = [string[]]@($Profile.Alpn)
    $clone.EnableGrease = $Profile.EnableGrease
    $clone.PaddingTargetSize = $Profile.PaddingTargetSize
    $clone.Sni = $Profile.Sni
    $clone.ExtensionOrder = [ushort[]]@($Profile.ExtensionOrder)
    $clone.CustomExtensions = @(
        foreach ($extension in $Profile.CustomExtensions) {
            $copy = [probe.Core.TlsExtension]::new()
            $copy.Type = $extension.Type
            $copy.Data = [byte[]]@($extension.Data)
            $copy
        }
    )
    $clone.CustomExtensionEntries = @(
        foreach ($entry in $Profile.CustomExtensionEntries) {
            $copy = [probe.Core.TlsProfileCustomExtension]::new()
            $copy.Type = $entry.Type
            $copy.Data = [byte[]]@($entry.Data)
            $copy.Mode = $entry.Mode
            $copy
        }
    )
    $clone.ClientRandom = if ($null -ne $Profile.ClientRandom) { [byte[]]@($Profile.ClientRandom) } else { $null }
    $clone.SessionId = if ($null -ne $Profile.SessionId) { [byte[]]@($Profile.SessionId) } else { $null }
    $clone.KeyShareGroups = if ($null -ne $Profile.KeyShareGroups) { [ushort[]]@($Profile.KeyShareGroups) } else { $null }
    $clone.LegacyVersion = $Profile.LegacyVersion

    return $clone
}

function ConvertTo-TlsProfileCustomExtensionEntry {
    param(
        [Parameter(Mandatory=$true)]
        [object[]]$InputObject
    )

    $entries = @()
    foreach ($item in $InputObject) {
        if ($null -eq $item) {
            continue
        }

        if ($item -is [probe.Core.TlsProfileCustomExtension]) {
            $entry = [probe.Core.TlsProfileCustomExtension]::new()
            $entry.Type = $item.Type
            $entry.Data = [byte[]]@($item.Data)
            $entry.Mode = $item.Mode
            $entries += $entry
            continue
        }

        if ($item -is [probe.Core.TlsExtension]) {
            $entry = [probe.Core.TlsProfileCustomExtension]::new()
            $entry.Type = $item.Type
            $entry.Data = [byte[]]@($item.Data)
            $entry.Mode = [probe.Core.TlsProfileExtensionMode]::ReplaceExisting
            $entries += $entry
            continue
        }

        $type = $item.type
        $data = $item.data
        if ($null -eq $type -or $null -eq $data) {
            throw "Custom extension entries must provide 'type' and 'data'."
        }

        $entry = [probe.Core.TlsProfileCustomExtension]::new()
        $entry.Type = [ushort]$type
        $entry.Data = [byte[]]@($data | ForEach-Object { [byte]$_ })
        if ($null -ne $item.mode) {
            $entry.Mode = [System.Enum]::Parse(
                [probe.Core.TlsProfileExtensionMode],
                [string]$item.mode,
                $true)
        }
        $entries += $entry
    }

    return $entries
}

function New-TlsProfile {
    [CmdletBinding()]
    param(
        [Parameter()]
        [ValidateSet("Chrome", "Firefox", "Safari", "Edge", "Legacy", "Curl", "Go", "Python", "Java", "OpenSsl", "Schannel", "Android")]
        [string]$Preset = "Chrome",

        [Parameter()]
        [string]$Sni = $null,

        [Parameter()]
        [object[]]$CustomExtension = @()
    )

    $profile = switch ($Preset) {
        "Chrome"  { [probe.Core.TlsProfilePresets]::CreateGreasedPaddedBrowserProfile($Sni) }
        "Firefox" { [probe.Core.TlsProfilePresets]::CreateUngreasedX25519FirstBrowserProfile($Sni) }
        "Safari"  { [probe.Core.TlsProfilePresets]::CreateUngreasedP256FirstBrowserProfile($Sni) }
        "Edge"    { [probe.Core.TlsProfilePresets]::CreateGreasedCompactBrowserProfile($Sni) }
        "Legacy"  { [probe.Core.TlsProfilePresets]::GetLegacy($Sni) }
        "Curl"    { [probe.Core.TlsProfilePresets]::CreateCommandLineClientProfile($Sni) }
        "Go"      { [probe.Core.TlsProfilePresets]::CreateCompiledRuntimeClientProfile($Sni) }
        "Python"  { [probe.Core.TlsProfilePresets]::CreateScriptingRuntimeClientProfile($Sni) }
        "Java"    { [probe.Core.TlsProfilePresets]::CreateManagedRuntimeClientProfile($Sni) }
        "OpenSsl" { [probe.Core.TlsProfilePresets]::CreateCryptoLibraryClientProfile($Sni) }
        "Schannel" { [probe.Core.TlsProfilePresets]::CreatePlatformTlsClientProfile($Sni) }
        "Android" { [probe.Core.TlsProfilePresets]::CreateMobileTlsClientProfile($Sni) }
    }

    if ($CustomExtension.Count -gt 0) {
        $profile.CustomExtensionEntries = @(ConvertTo-TlsProfileCustomExtensionEntry -InputObject $CustomExtension)
    }

    return $profile
}

function Invoke-TlsEngineProbe {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$TargetHost,

        [Parameter()]
        [int]$Port = 443,

        [Parameter(Mandatory=$true)]
        [probe.Core.TlsProfile]$Profile,

        [Parameter()]
        [int]$TimeoutMs = 5000,

        [Parameter()]
        [object[]]$CustomExtension = @()
    )

    $effectiveProfile = Copy-TlsProfile -Profile $Profile
    if ($CustomExtension.Count -gt 0) {
        $effectiveProfile.CustomExtensionEntries = @(ConvertTo-TlsProfileCustomExtensionEntry -InputObject $CustomExtension)
    }

    $chBytes = [probe.Core.TlsEngine]::BuildClientHello($effectiveProfile)
    $csharpResult = [probe.Core.TlsEngine]::PerformProbe($TargetHost, $Port, $chBytes, $TimeoutMs)

    return $csharpResult
}

function Invoke-TlsHandshake {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$TargetHost,

        [Parameter()]
        [int]$Port = 443,

        [Parameter(Mandatory=$true)]
        [probe.Core.TlsProfile]$Profile,

        [Parameter()]
        [int]$TimeoutMs = 15000,

        [Parameter()]
        [object[]]$CustomExtension = @()
    )

    $effectiveProfile = Copy-TlsProfile -Profile $Profile
    if ($CustomExtension.Count -gt 0) {
        $effectiveProfile.CustomExtensionEntries = @(ConvertTo-TlsProfileCustomExtensionEntry -InputObject $CustomExtension)
    }

    return [probe.Core.TlsEngine]::PerformHandshake($TargetHost, $Port, $effectiveProfile, $TimeoutMs)
}

function Invoke-TlsEntropyCheck {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$TargetHost,

        [Parameter()]
        [int]$Port = 443,

        [Parameter()]
        [int]$Samples = 8,

        [Parameter()]
        [int]$TimeoutMs = 5000
    )

    $randoms = [probe.Core.TlsEngine]::CollectServerRandoms($TargetHost, $Port, $Samples, $TimeoutMs)
    return [probe.Core.Reconnaissance.ServerEntropyAnalyzer]::Analyze($randoms)
}

function Invoke-TlsTimingCheck {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$TargetHost,

        [Parameter()]
        [int]$Port = 443,

        [Parameter()]
        [int]$ProbesPerCipher = 8,

        [Parameter()]
        [int]$TimeoutMs = 5000,

        [Parameter()]
        [ushort[]]$CipherSuites = $null,

        [Parameter()]
        [double]$SigmaFactor = 3.0,

        [Parameter()]
        [double]$FirstByteCvThreshold = 0.5
    )

    $cipherList = $null
    if ($null -ne $CipherSuites -and $CipherSuites.Count -gt 0) {
        $cipherList = [System.Collections.Generic.List[ushort]]::new()
        foreach ($c in $CipherSuites) {
            $cipherList.Add([ushort]$c)
        }
    }

    return [probe.Core.Offensive.TimingSideChannelChecker]::Check(
        $TargetHost, $Port, $ProbesPerCipher, $TimeoutMs, $cipherList, $SigmaFactor, $FirstByteCvThreshold)
}

function Get-TlsEchConfig {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$EchConfigListBase64
    )

    return [probe.Core.Ech.EchConfigCodec]::ParseBase64($EchConfigListBase64)
}

function Invoke-TlsEchProbe {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$TargetHost,

        [Parameter()]
        [int]$Port = 443,

        [Parameter(Mandatory=$true)]
        [string]$EchConfigListBase64,

        [Parameter()]
        [int]$TimeoutMs = 5000
    )

    $configs = [probe.Core.Ech.EchConfigCodec]::ParseBase64($EchConfigListBase64)
    if ($configs.Count -eq 0) {
        throw "No ECHConfig parsed from the provided base64 ECHConfigList."
    }

    $config = $configs | Where-Object { $_.IsSupportedByClient } | Select-Object -First 1
    if ($null -eq $config) {
        throw "No ECHConfig in the list is supported by this client (requires DHKEM(X25519, HKDF-SHA256))."
    }

    return [probe.Core.Ech.EchProbe]::Probe($TargetHost, $Port, $config, $TimeoutMs)
}

function Invoke-TlsFirewalk {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$TargetHost,

        [Parameter()]
        [int]$Port = 443,

        [Parameter()]
        [ValidateSet('Udp','TcpSyn','IcmpEcho')]
        [string]$ProbeKind = 'Udp',

        [Parameter()]
        [int]$MaxHops = 30,

        [Parameter()]
        [int]$TimeoutMs = 2000
    )

    $kind = [probe.Core.Reconnaissance.FirewalkProbeKind]::Udp
    if ($ProbeKind -eq 'TcpSyn') {
        $kind = [probe.Core.Reconnaissance.FirewalkProbeKind]::TcpSyn
    }
    elseif ($ProbeKind -eq 'IcmpEcho') {
        $kind = [probe.Core.Reconnaissance.FirewalkProbeKind]::IcmpEcho
    }

    return [probe.Core.Reconnaissance.FirewalkChecker]::Trace($TargetHost, $Port, $kind, $MaxHops, $TimeoutMs)
}

function Invoke-TlsEncapsulatedFirewalk {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$TargetHost,

        [Parameter()]
        [int]$Port = 443,

        [Parameter()]
        [ValidateSet('IpInIp','Gre')]
        [string]$Encapsulation = 'IpInIp',

        [Parameter()]
        [int]$MaxHops = 30,

        [Parameter()]
        [int]$TimeoutMs = 2000
    )

    $encap = [System.Enum]::Parse([probe.Core.Reconnaissance.FirewalkEncapsulation], $Encapsulation, $true)
    return [probe.Core.Reconnaissance.FirewalkChecker]::TraceEncapsulated($TargetHost, $Port, $encap, $MaxHops, $TimeoutMs)
}

function Invoke-TlsSpeculativeRoute {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$TargetHost,

        [Parameter()]
        [int]$MaxHops = 1,

        [Parameter()]
        [int]$TimeoutMs = 2000
    )

    return [probe.Core.Reconnaissance.FirewalkChecker]::SpeculateRoutes($TargetHost, $MaxHops, $TimeoutMs)
}

function Invoke-TlsFirewalkPortSweep {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$TargetHost,

        [Parameter(Mandatory=$true)]
        [int[]]$Ports,

        [Parameter()]
        [ValidateSet('Udp','TcpSyn','IcmpEcho')]
        [string]$ProbeKind = 'TcpSyn',

        [Parameter()]
        [int]$MaxHops = 30,

        [Parameter()]
        [int]$TimeoutMs = 2000
    )

    $kind = [probe.Core.Reconnaissance.FirewalkProbeKind]::TcpSyn
    if ($ProbeKind -eq 'Udp') {
        $kind = [probe.Core.Reconnaissance.FirewalkProbeKind]::Udp
    }
    elseif ($ProbeKind -eq 'IcmpEcho') {
        $kind = [probe.Core.Reconnaissance.FirewalkProbeKind]::IcmpEcho
    }

    $portsList = [System.Collections.Generic.List[int]]::new()
    foreach ($p in $Ports) {
        $portsList.Add([int]$p)
    }

    return [probe.Core.Reconnaissance.FirewalkChecker]::FirewalkPortSweep($TargetHost, $portsList, $kind, $MaxHops, $TimeoutMs)
}

function Invoke-TlsFirewalkAcl {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$Gateway,

        [Parameter(Mandatory=$true)]
        [string]$Target,

        [Parameter(Mandatory=$true)]
        [int[]]$Ports,

        [Parameter()]
        [ValidateSet('Udp','TcpSyn','IcmpEcho')]
        [string]$ProbeKind = 'TcpSyn',

        [Parameter()]
        [int]$GatewayDistance = 0,

        [Parameter()]
        [int]$MaxHops = 30,

        [Parameter()]
        [int]$TimeoutMs = 2000
    )

    $kind = [probe.Core.Reconnaissance.FirewalkProbeKind]::TcpSyn
    if ($ProbeKind -eq 'Udp') {
        $kind = [probe.Core.Reconnaissance.FirewalkProbeKind]::Udp
    }
    elseif ($ProbeKind -eq 'IcmpEcho') {
        $kind = [probe.Core.Reconnaissance.FirewalkProbeKind]::IcmpEcho
    }

    $portsList = [System.Collections.Generic.List[int]]::new()
    foreach ($p in $Ports) {
        $portsList.Add([int]$p)
    }

    return [probe.Core.Reconnaissance.FirewalkChecker]::Firewalk($Gateway, $Target, $portsList, $kind, $GatewayDistance, $MaxHops, $TimeoutMs)
}

function Invoke-TlsEncapsulationProbe {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$TargetHost,

        [Parameter()]
        [switch]$Send,

        [Parameter()]
        [int]$TimeoutMs = 2000
    )

    if ($Send) {
        return [probe.Core.Offensive.EncapsulationProber]::Probe($TargetHost, $TimeoutMs)
    }
    return [probe.Core.Offensive.EncapsulationProber]::BuildForHost($TargetHost)
}

function Invoke-TlsProtocolSweep {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$TargetHost,

        [Parameter()]
        [byte[]]$Protocols = @(1, 4, 6, 17, 41, 47, 50, 51, 89, 112, 132, 137),

        [Parameter()]
        [int]$TimeoutMs = 2000
    )

    return [probe.Core.Reconnaissance.FirewalkChecker]::ProtocolSweep($TargetHost, $Protocols, $TimeoutMs)
}

function Invoke-TlsProtocolFuzz {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$TargetHost,

        [Parameter()]
        [switch]$Send,

        [Parameter()]
        [int]$TimeoutMs = 2000
    )

    if ($Send) {
        return [probe.Core.Offensive.ProtocolFuzzer]::Fuzz($TargetHost, $TimeoutMs)
    }
    return [probe.Core.Offensive.ProtocolFuzzer]::GenerateForHost($TargetHost)
}

function Invoke-TlsSpoofProbe {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$DestinationIp,

        [Parameter(Mandatory=$true)]
        [string]$SpoofedSourceIp,

        [Parameter(Mandatory=$true)]
        [byte[]]$SourceMac,

        [Parameter(Mandatory=$true)]
        [byte[]]$DestinationMac,

        [Parameter()]
        [byte]$Protocol = 1,

        [Parameter()]
        [string]$Device
    )

    $ipv4Bytes = [probe.Core.RawIp.ProbeTransport]::BuildIpv4(
        [System.Net.IPAddress]::Parse($SpoofedSourceIp),
        [System.Net.IPAddress]::Parse($DestinationIp),
        $Protocol)

    return [probe.Core.RawIp.SpoofedSender]::SendSpoofedIpv4($Device, $SourceMac, $DestinationMac, $ipv4Bytes)
}

function Invoke-TlsStartTlsProbe {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$TargetHost,

        [Parameter()]
        [int]$Port = 587,

        [Parameter(Mandatory=$true)]
        [ValidateSet('Smtp','Imap','Pop3','Ftp','Ldap','Xmpp','PostgreSql')]
        [string]$Protocol,

        [Parameter()]
        [ValidateSet("Chrome", "Firefox", "Safari", "Legacy", "Curl", "Go", "Python", "Java")]
        [string]$Preset = 'Chrome',

        [Parameter()]
        [int]$TimeoutMs = 5000
    )

    $profile = New-TlsProfile -Preset $Preset -Sni $TargetHost
    $chBytes = [probe.Core.TlsEngine]::BuildClientHello($profile)
    $proto = [System.Enum]::Parse([probe.Core.Transport.StartTlsProtocol], $Protocol, $true)

    return [probe.Core.TlsEngine]::PerformStartTlsProbe($TargetHost, $Port, $proto, $chBytes, $TimeoutMs)
}

function Invoke-TlsExtensionDiff {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$TargetHost,

        [Parameter()]
        [int]$Port = 443,

        [Parameter()]
        [int]$TimeoutMs = 5000
    )

    return [probe.Core.Reconnaissance.ExtensionDiffer]::Probe($TargetHost, $Port, $TimeoutMs)
}

function Invoke-TlsStackFingerprint {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$TargetHost,

        [Parameter()]
        [int]$Port = 443,

        [Parameter()]
        [ValidateSet("Chrome", "Firefox", "Safari", "Edge", "Legacy", "Curl", "Go", "Python", "Java", "OpenSsl", "Schannel", "Android")]
        [string]$Preset = 'Chrome',

        [Parameter()]
        [int]$TimeoutMs = 5000
    )

    $profile = New-TlsProfile -Preset $Preset -Sni $TargetHost
    $probe = [probe.Core.TlsEngine]::PerformProbe(
        $TargetHost, $Port, [probe.Core.TlsEngine]::BuildClientHello($profile), $TimeoutMs)
    return [probe.Core.Reconnaissance.TlsStackFingerprinter]::Fingerprint($probe)
}

function Invoke-TlsCcsInjectionCheck {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$TargetHost,

        [Parameter()]
        [int]$Port = 443,

        [Parameter()]
        [int]$TimeoutMs = 5000
    )

    return [probe.Core.Offensive.CcsInjectionChecker]::Check($TargetHost, $Port, $TimeoutMs)
}

function Invoke-TlsRobotMarvinCheck {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$TargetHost,

        [Parameter()]
        [int]$Port = 443,

        [Parameter()]
        [int]$Samples = 6,

        [Parameter()]
        [int]$TimeoutMs = 5000
    )

    return [probe.Core.Offensive.RsaPaddingOracleChecker]::Check($TargetHost, $Port, $Samples, $TimeoutMs)
}

function Invoke-TlsTicketbleedCheck {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$TargetHost,

        [Parameter()]
        [int]$Port = 443,

        [Parameter()]
        [int]$TimeoutMs = 5000
    )

    return [probe.Core.Offensive.SessionTicketBoundaryChecker]::Check($TargetHost, $Port, $TimeoutMs)
}

function Invoke-TlsCbcPaddingOracleCheck {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$TargetHost,

        [Parameter()]
        [int]$Port = 443,

        [Parameter()]
        [int]$Samples = 3,

        [Parameter()]
        [int]$TimeoutMs = 5000
    )

    return [probe.Core.Offensive.CbcPaddingOracleChecker]::Check($TargetHost, $Port, $Samples, $TimeoutMs)
}

function Invoke-TlsAlpacaCheck {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$TargetHost,

        [Parameter()]
        [int]$Port = 443,

        [Parameter()]
        [int]$TimeoutMs = 5000
    )

    return [probe.Core.Offensive.CrossProtocolConfusionChecker]::Check($TargetHost, $Port, $TimeoutMs)
}

function Invoke-TlsCertValidate {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$TargetHost,

        [Parameter()]
        [int]$Port = 443,

        [Parameter()]
        [int]$TimeoutMs = 15000,

        [Parameter()]
        [string]$Sni = $TargetHost
    )

    $profile = New-TlsProfile -Preset Chrome -Sni $Sni
    $handshake = [probe.Core.TlsEngine]::PerformHandshake($TargetHost, $Port, $profile, $TimeoutMs)

    if ($handshake.DecryptedHandshake -and $handshake.DecryptedHandshake.Certificates.Count -gt 0) {
        $leaf = $handshake.DecryptedHandshake.Certificates[0]
        $intermediates = [System.Collections.Generic.List[byte[]]]::new()
        for ($i = 1; $i -lt $handshake.DecryptedHandshake.Certificates.Count; $i++) {
            $intermediates.Add($handshake.DecryptedHandshake.Certificates[$i])
        }
        return [probe.Core.Offensive.CertificateValidator]::Validate($TargetHost, $leaf, $intermediates, $null)
    }

    $result = [probe.Core.Offensive.CertificateValidationResult]::new()
    $result.Host = $TargetHost
    return $result
}

function ConvertTo-TlsReport {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [probe.Core.Offensive.VulnerabilityFinding[]]$Findings,

        [Parameter()]
        [ValidateSet("Json", "Sarif")]
        [string]$Format = "Sarif",

        [Parameter()]
        [string]$Target = $null,

        [Parameter()]
        [string]$OutFile = $null
    )

    $report = if ($Format -eq "Json") {
        [probe.Core.Offensive.ReportWriter]::ToJson($Findings)
    } else {
        [probe.Core.Offensive.ReportWriter]::ToSarif($Findings, $Target)
    }

    if ($OutFile) {
        Set-Content -Path $OutFile -Value $report -Encoding utf8
        return (Resolve-Path $OutFile).Path
    }

    return $report
}

function Invoke-TlsVulnerabilityScan {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$TargetHost,

        [Parameter()]
        [int]$Port = 443,

        [Parameter()]
        [int]$TimeoutMs = 15000,

        [Parameter()]
        [string]$Sni = $TargetHost,

        [Parameter()]
        [switch]$IncludeCertificates
    )

    $findings = [System.Collections.Generic.List[probe.Core.Offensive.VulnerabilityFinding]]::new()

    $sweep = [probe.Core.TlsEngine]::RunCipherSweep($TargetHost, $Port, $TimeoutMs)
    foreach ($finding in [probe.Core.Offensive.VulnerabilityMapper]::MapCipherSweep($sweep)) {
        $findings.Add($finding)
    }

    if ($IncludeCertificates) {
        $profile = New-TlsProfile -Preset Chrome -Sni $Sni
        $handshake = [probe.Core.TlsEngine]::PerformHandshake($TargetHost, $Port, $profile, $TimeoutMs)
        if ($handshake.DecryptedHandshake) {
            foreach ($finding in [probe.Core.Offensive.VulnerabilityMapper]::MapCertificates($handshake.DecryptedHandshake.ParsedCertificates)) {
                $findings.Add($finding)
            }
        }
    }

    return $findings
}

function Invoke-TlsDowngradeCheck {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$TargetHost,

        [Parameter()]
        [int]$Port = 443,

        [Parameter()]
        [int]$TimeoutMs = 8000
    )

    return [probe.Core.Offensive.DowngradeChecker]::RunDowngradeCheck($TargetHost, $Port, $TimeoutMs)
}

function Invoke-TlsRenegotiationCheck {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$TargetHost,

        [Parameter()]
        [int]$Port = 443,

        [Parameter()]
        [int]$TimeoutMs = 8000
    )

    return [probe.Core.Offensive.RenegotiationChecker]::Check($TargetHost, $Port, $TimeoutMs)
}

function Invoke-TlsCompressionCheck {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$TargetHost,

        [Parameter()]
        [int]$Port = 443,

        [Parameter()]
        [int]$TimeoutMs = 8000
    )

    return [probe.Core.Offensive.CompressionChecker]::Check($TargetHost, $Port, $TimeoutMs)
}

function Invoke-TlsZeroRttCheck {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$TargetHost,

        [Parameter()]
        [int]$Port = 443,

        [Parameter()]
        [int]$TimeoutMs = 15000
    )

    return [probe.Core.Offensive.ZeroRttReplayChecker]::Run($TargetHost, $Port, $TimeoutMs)
}

function Invoke-Tls12Handshake {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$TargetHost,

        [Parameter()]
        [int]$Port = 443,

        [Parameter()]
        [int]$TimeoutMs = 15000
    )

    $profile = [probe.Core.TlsProfilePresets]::GetLegacy($TargetHost)
    return [probe.Core.Tls12Engine]::PerformHandshake($TargetHost, $Port, $profile, $TimeoutMs)
}

function Invoke-TlsHeartbleedCheck {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$TargetHost,

        [Parameter()]
        [int]$Port = 443,

        [Parameter()]
        [int]$TimeoutMs = 15000
    )

    return [probe.Core.Offensive.HeartbeatBoundsChecker]::Check($TargetHost, $Port, $TimeoutMs)
}

function Invoke-TlsNonceReuseCheck {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$TargetHost,

        [Parameter()]
        [int]$Port = 443,

        [Parameter()]
        [int]$HandshakeCount = 32,

        [Parameter()]
        [int]$TimeoutMs = 15000
    )

    return [probe.Core.Offensive.NonceReuseChecker]::Check($TargetHost, $Port, $HandshakeCount, $TimeoutMs)
}

function Invoke-TlsJa3Fingerprint {
    [CmdletBinding()]
    param(
        [Parameter()]
        [ValidateSet("Chrome", "Firefox", "Safari", "Edge", "Legacy", "Curl", "Go", "Python", "Java", "OpenSsl", "Schannel", "Android")]
        [string]$Preset = "Chrome",

        [Parameter()]
        [string]$Sni = "example.com"
    )

    $profile = New-TlsProfile -Preset $Preset -Sni $Sni
    return [probe.Core.Reconnaissance.Ja3Fingerprinter]::Compute($profile)
}

function Invoke-TlsJa4Fingerprint {
    [CmdletBinding()]
    param(
        [Parameter()]
        [ValidateSet("Chrome", "Firefox", "Safari", "Edge", "Legacy", "Curl", "Go", "Python", "Java", "OpenSsl", "Schannel", "Android")]
        [string]$Preset = "Chrome",

        [Parameter()]
        [string]$Sni = "example.com"
    )

    $profile = New-TlsProfile -Preset $Preset -Sni $Sni
    return [probe.Core.Reconnaissance.Ja4Fingerprinter]::Compute($profile)
}

function Invoke-TlsPolicyAnalyze {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$TargetHost,

        [Parameter()]
        [int]$Port = 443,

        [Parameter()]
        [int]$TimeoutMs = 5000,

        [Parameter()]
        [string]$RulesJson
    )

    if ($PSBoundParameters.ContainsKey('RulesJson')) {
        return [probe.Core.Policy.TlsPolicyEngine]::Analyze($TargetHost, $Port, $TimeoutMs, $RulesJson)
    }
    return [probe.Core.Policy.TlsPolicyEngine]::Analyze($TargetHost, $Port, $TimeoutMs)
}

function Get-TlsPolicyRules {
    return [probe.Core.Policy.TlsPolicyEngine]::DefaultRulesJson
}

function Invoke-TlsScan {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string[]]$Target,

        [Parameter()]
        [ValidateSet('Handshake','VulnerabilityScan','DowngradeCheck','RenegotiationCheck','CompressionCheck','ZeroRttReplay','Heartbleed','ServerEntropy')]
        [string[]]$Tests = @('VulnerabilityScan','DowngradeCheck','RenegotiationCheck','CompressionCheck'),

        [Parameter()]
        [int]$MaxConcurrency = 4,

        [Parameter()]
        [int]$MinIntervalMs = 0,

        [Parameter()]
        [int]$ScanDelayMs = 0,

        [Parameter()]
        [int]$TimeoutMs = 15000,

        [Parameter()]
        [string[]]$Allowlist,

        [Parameter()]
        [string]$AuditLogPath
    )

    $testKind = [probe.Core.Scanning.TlsTestKind]::None
    foreach ($t in $Tests) {
        $enumTest = if ($t -eq 'Heartbleed') { 'HeartbeatBounds' } else { $t }
        $testKind = $testKind -bor [probe.Core.Scanning.TlsTestKind]::$enumTest
    }

    $targets = [System.Collections.Generic.List[probe.Core.Scanning.TlsScanTarget]]::new()
    foreach ($t in $Target) {
        $parts = $t -split ':', 2
        $host = $parts[0]
        $port = 443
        if ($parts.Length -gt 1) { $port = [int]$parts[1] }
        $targetObj = [probe.Core.Scanning.TlsScanTarget]::new()
        $targetObj.Host = $host
        $targetObj.Port = $port
        $targets.Add($targetObj)
    }

    $options = [probe.Core.Scanning.TlsScanOptions]::new()
    $options.MaxConcurrency = $MaxConcurrency
    $options.MinIntervalPerTarget = [TimeSpan]::FromMilliseconds($MinIntervalMs)
    $options.ScanDelay = [TimeSpan]::FromMilliseconds($ScanDelayMs)
    $options.Tests = $testKind
    $options.TimeoutMs = $TimeoutMs
    if ($PSBoundParameters.ContainsKey('AuditLogPath')) { $options.AuditLogPath = $AuditLogPath }
    if ($Allowlist -and $Allowlist.Count -gt 0) {
        $options.TargetAllowlist = [System.Collections.Generic.HashSet[string]]::new([string[]]$Allowlist)
    }

    $controller = [probe.Core.Scanning.TlsScanController]::new($options)
    $results = $controller.ScanAsync($targets).GetAwaiter().GetResult()

    return [pscustomobject]@{
        Results = $results
        Audit   = $controller.Audit.Entries
    }
}

function Invoke-TlsCipherSweep {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$TargetHost,

        [Parameter()]
        [int]$Port = 443,

        [Parameter()]
        [int]$TimeoutMs = 5000
    )

    Write-Host "Starting TLS Cipher Sweep against $TargetHost`:$Port..." -ForegroundColor Cyan
    $results = [probe.Core.TlsEngine]::RunCipherSweep($TargetHost, $Port, $TimeoutMs)
    return $results
}

function Invoke-TlsSslHandshakeProbe {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$TargetHost,

        [Parameter()]
        [int]$Port = 443,

        [Parameter()]
        [string]$Sni = $TargetHost,

        [Parameter(Mandatory=$true)]
        [System.Security.Authentication.SslProtocols]$AllowedProtocols,

        [Parameter()]
        [int]$TimeoutMs = 8000,

        [Parameter()]
        [string[]]$ApplicationProtocols = @(),

        [Parameter()]
        [switch]$IgnoreCertificateErrors
    )

    return [probe.Core.SslStreamDiagnostics]::ProbeHandshake(
        $TargetHost,
        $Port,
        $Sni,
        $AllowedProtocols,
        $TimeoutMs,
        $IgnoreCertificateErrors.IsPresent,
        $ApplicationProtocols)
}

function Invoke-TlsSslProtocolMatrix {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$Uri,

        [Parameter()]
        [string]$Sni,

        [Parameter()]
        [int]$TimeoutMs = 8000,

        [Parameter()]
        [switch]$IgnoreCertificateErrors
    )

    return [probe.Core.SslStreamDiagnostics]::RunProtocolMatrix(
        [Uri]$Uri,
        $Sni,
        $TimeoutMs,
        $IgnoreCertificateErrors.IsPresent)
}

function Invoke-TlsSslAlpnDiagnostics {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$Uri,

        [Parameter()]
        [string]$Sni,

        [Parameter()]
        [int]$TimeoutMs = 8000,

        [Parameter()]
        [switch]$IgnoreCertificateErrors,

        [Parameter()]
        [int]$SchannelLookbackSeconds = 90
    )

    return [probe.Core.SslStreamDiagnostics]::RunAlpnDiagnostics(
        [Uri]$Uri,
        $Sni,
        $TimeoutMs,
        $IgnoreCertificateErrors.IsPresent,
        $SchannelLookbackSeconds)
}

function Invoke-TlsRawExchange {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$TargetHost,

        [Parameter()]
        [int]$Port = 443,

        [Parameter()]
        [string]$Sni = $TargetHost,

        [Parameter()]
        [System.Security.Authentication.SslProtocols]$AllowedProtocols =
            ([System.Security.Authentication.SslProtocols]::Tls12 -bor [System.Security.Authentication.SslProtocols]::Tls13),

        [Parameter()]
        [int]$TimeoutMs = 8000,

        [Parameter()]
        [string[]]$ApplicationProtocols = @(),

        [Parameter(Mandatory=$true)]
        [byte[]]$RequestBytes,

        [Parameter()]
        [int]$ReadBufferSize = 16384,

        [Parameter()]
        [switch]$IgnoreCertificateErrors
    )

    $request = [probe.Core.TlsRawExchangeRequest]::new()
    $request.Host = $TargetHost
    $request.Port = $Port
    $request.Sni = $Sni
    $request.AllowedProtocols = $AllowedProtocols
    $request.TimeoutMs = $TimeoutMs
    $request.IgnoreCertificateErrors = $IgnoreCertificateErrors.IsPresent
    $request.ReadBufferSize = $ReadBufferSize
    $request.RequestBytes = $RequestBytes
    foreach ($protocol in $ApplicationProtocols) {
        $request.ApplicationProtocols.Add($protocol)
    }

    return [probe.Core.SslStreamDiagnostics]::ExchangeRaw($request)
}

function Invoke-TlsRawHttp {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$TargetHost,

        [Parameter()]
        [int]$Port = 443,

        [ValidateSet("GET","POST","PUT","DELETE","HEAD","OPTIONS","PATCH")]
        [string]$Method = "GET",

        [Parameter()]
        [string]$Path = "/",

        [Parameter()]
        [hashtable]$Headers = @{},

        [Parameter()]
        [string]$Body = "",

        [Parameter()]
        [string]$Sni = $TargetHost,

        [Parameter()]
        [System.Security.Authentication.SslProtocols]$AllowedProtocols =
            ([System.Security.Authentication.SslProtocols]::Tls12 -bor [System.Security.Authentication.SslProtocols]::Tls13),

        [Parameter()]
        [int]$TimeoutMs = 8000,

        [Parameter()]
        [string[]]$ApplicationProtocols = @(),

        [Parameter()]
        [string]$BodyEncodingName = "utf-8",

        [Parameter()]
        [string]$ResponseEncodingName = "utf-8",

        [Parameter()]
        [switch]$IgnoreCertificateErrors
    )

    $request = [probe.Core.TlsHttpRequest]::new()
    $request.Host = $TargetHost
    $request.Port = $Port
    $request.Sni = $Sni
    $request.Method = $Method
    $request.Path = $Path
    $request.Body = $Body
    $request.BodyEncodingName = $BodyEncodingName
    $request.ResponseEncodingName = $ResponseEncodingName
    $request.AllowedProtocols = $AllowedProtocols
    $request.TimeoutMs = $TimeoutMs
    $request.IgnoreCertificateErrors = $IgnoreCertificateErrors.IsPresent

    foreach ($key in $Headers.Keys) {
        $request.Headers[[string]$key] = [string]$Headers[$key]
    }

    foreach ($protocol in $ApplicationProtocols) {
        $request.ApplicationProtocols.Add($protocol)
    }

    return [probe.Core.SslStreamDiagnostics]::SendHttpRequest($request)
}

function Invoke-TlsWebRequest {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$Url,

        [Parameter()]
        [ValidateSet("GET","POST","PUT","DELETE","HEAD","OPTIONS","PATCH")]
        [string]$Method = "GET",

        [Parameter()]
        [hashtable]$Headers = @{},

        [Parameter()]
        [string]$Body = "",

        [Parameter()]
        [string]$BodyEncodingName = "utf-8",

        [Parameter()]
        [string]$ResponseEncodingName = "utf-8",

        [Parameter()]
        [int]$TimeoutMs = 15000,

        [Parameter()]
        [switch]$CaptureCertificates,

        [Parameter()]
        [switch]$IgnoreCertificateErrors,

        [Parameter()]
        [switch]$UseProxy,

        [Parameter()]
        [string]$ProxyUri,

        [Parameter()]
        [switch]$UseDefaultProxyCredentials
    )

    $requestType = [AppDomain]::CurrentDomain.GetAssemblies() |
        ForEach-Object { $_.GetType('probe.Core.WebTlsRequest', $false) } |
        Where-Object { $null -ne $_ } |
        Select-Object -First 1
    $diagnosticsType = [AppDomain]::CurrentDomain.GetAssemblies() |
        ForEach-Object { $_.GetType('probe.Core.WebRequestDiagnostics', $false) } |
        Where-Object { $null -ne $_ } |
        Select-Object -First 1

    if ($null -eq $requestType -or $null -eq $diagnosticsType) {
        throw "probe.Core web request types are not available. Rebuild and reload probe.Core.dll."
    }

    $request = [Activator]::CreateInstance($requestType)
    $request.Url = $Url
    $request.Method = $Method
    $request.Body = $Body
    $request.BodyEncodingName = $BodyEncodingName
    $request.ResponseEncodingName = $ResponseEncodingName
    $request.TimeoutMs = $TimeoutMs
    $request.CaptureCertificates = $CaptureCertificates.IsPresent
    $request.IgnoreCertificateErrors = $IgnoreCertificateErrors.IsPresent
    $request.Proxy.UseProxy = $UseProxy.IsPresent
    $request.Proxy.ProxyUri = $ProxyUri
    $request.Proxy.UseDefaultCredentials = $UseDefaultProxyCredentials.IsPresent

    foreach ($key in $Headers.Keys) {
        $request.Headers[[string]$key] = [string]$Headers[$key]
    }

    return $diagnosticsType.GetMethod('Send').Invoke($null, @($request))
}

function Save-TlsCertificateArtifacts {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        $Response,

        [Parameter()]
        [string]$Pkcs7Path,

        [Parameter()]
        [string]$PolicyErrorsPath,

        [Parameter()]
        [string]$IndividualCertificateDirectory,

        [Parameter()]
        [string]$IndividualCertificateBaseName = "Certinfo"
    )

    $optionsType = [AppDomain]::CurrentDomain.GetAssemblies() |
        ForEach-Object { $_.GetType('probe.Core.CertificateArtifactOptions', $false) } |
        Where-Object { $null -ne $_ } |
        Select-Object -First 1
    $diagnosticsType = [AppDomain]::CurrentDomain.GetAssemblies() |
        ForEach-Object { $_.GetType('probe.Core.WebRequestDiagnostics', $false) } |
        Where-Object { $null -ne $_ } |
        Select-Object -First 1

    if ($null -eq $optionsType -or $null -eq $diagnosticsType) {
        throw "probe.Core certificate artifact types are not available. Rebuild and reload probe.Core.dll."
    }

    $options = [Activator]::CreateInstance($optionsType)
    $options.Pkcs7Path = $Pkcs7Path
    $options.PolicyErrorsPath = $PolicyErrorsPath
    $options.IndividualCertificateDirectory = $IndividualCertificateDirectory
    $options.IndividualCertificateBaseName = $IndividualCertificateBaseName

    $diagnosticsType.GetMethod('SaveCertificateArtifacts').Invoke($null, @($Response, $options)) | Out-Null
}

Export-ModuleMember -Function New-TlsProfile, Invoke-TlsEngineProbe, Invoke-TlsHandshake, Invoke-Tls12Handshake, Invoke-TlsHeartbleedCheck, Invoke-TlsNonceReuseCheck, Invoke-TlsJa3Fingerprint, Invoke-TlsJa4Fingerprint, Invoke-TlsPolicyAnalyze, Get-TlsPolicyRules, Invoke-TlsScan, Invoke-TlsEntropyCheck, Invoke-TlsCipherSweep, Invoke-TlsVulnerabilityScan, Invoke-TlsDowngradeCheck, Invoke-TlsRenegotiationCheck, Invoke-TlsCompressionCheck, Invoke-TlsZeroRttCheck, Invoke-TlsTimingCheck, Invoke-TlsEchProbe, Get-TlsEchConfig, Invoke-TlsFirewalk, Invoke-TlsEncapsulatedFirewalk, Invoke-TlsFirewalkPortSweep, Invoke-TlsFirewalkAcl, Invoke-TlsSpeculativeRoute, Invoke-TlsEncapsulationProbe, Invoke-TlsProtocolSweep, Invoke-TlsProtocolFuzz, Invoke-TlsSpoofProbe, Invoke-TlsStartTlsProbe, Invoke-TlsExtensionDiff, Invoke-TlsStackFingerprint, Invoke-TlsCcsInjectionCheck, Invoke-TlsRobotMarvinCheck, Invoke-TlsTicketbleedCheck, Invoke-TlsCbcPaddingOracleCheck, Invoke-TlsAlpacaCheck, Invoke-TlsCertValidate, ConvertTo-TlsReport, Invoke-TlsSslHandshakeProbe, Invoke-TlsSslProtocolMatrix, Invoke-TlsSslAlpnDiagnostics, Invoke-TlsRawExchange, Invoke-TlsRawHttp, Invoke-TlsWebRequest, Save-TlsCertificateArtifacts
