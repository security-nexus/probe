# Test-EngineDiagnostics.ps1
# Runs TLS probing diagnostics against a target and infers endpoint capabilities.
# Uses the C# TlsDiagnosticsEngine adaptive state machine (Chrome -> Firefox -> Legacy fallback).

[CmdletBinding()]
param(
    [Parameter(Mandatory=$true, Position=0)]
    [string]$TargetHost,

    [Parameter(Position=1)]
    [int]$Port = 443,

    [Parameter()]
    [int]$TimeoutMs = 5000,

    # Optional JSON string to override TlsProfile fields for a single custom probe.
    # Example: '{"enablegrease":false,"supportedversions":[771]}'
    # Supported keys: enablegrease, paddingTargetSize, supportedversions (array of ints), ciphersuites (array of ints)
    [Parameter()]
    [string]$ProfileConfig = $null
)

# Import the module
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$modulePath = Join-Path $scriptDir "probeEngine.psm1"
Import-Module $modulePath -Force

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host " TLS Diagnostic Probing: $TargetHost`:$Port" -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan

if ($ProfileConfig) {
    # Custom single-probe mode
    Write-Host "Custom configuration detected. Constructing custom TLS Profile..." -ForegroundColor Yellow

    $cfg = $ProfileConfig | ConvertFrom-Json
    $profile = [probe.Core.TlsProfilePresets]::CreateGreasedPaddedBrowserProfile($TargetHost)

    if ($null -ne $cfg.enablegrease)       { $profile.EnableGrease = [bool]$cfg.enablegrease }
    if ($null -ne $cfg.paddingTargetSize)  { $profile.PaddingTargetSize = [int]$cfg.paddingTargetSize }

    if ($null -ne $cfg.supportedversions) {
        $profile.SupportedVersions = [ushort[]]($cfg.supportedversions | ForEach-Object { [ushort]$_ })
    }
    if ($null -ne $cfg.ciphersuites) {
        $profile.CipherSuites = [ushort[]]($cfg.ciphersuites | ForEach-Object { [ushort]$_ })
    }
    if ($null -ne $cfg.customextensions) {
        $profile.CustomExtensionEntries = @(
            foreach ($extensionConfig in $cfg.customextensions) {
                $entry = [probe.Core.TlsProfileCustomExtension]::new()
                $entry.Type = [ushort]$extensionConfig.type
                $entry.Data = [byte[]]@($extensionConfig.data | ForEach-Object { [byte]$_ })
                if ($null -ne $extensionConfig.mode) {
                    $entry.Mode = [System.Enum]::Parse(
                        [probe.Core.TlsProfileExtensionMode],
                        [string]$extensionConfig.mode,
                        $true)
                }
                $entry
            }
        )
    }

    Write-Host "Running Custom Configured TLS Probe..." -ForegroundColor Yellow
    $chBytes = [probe.Core.TlsEngine]::BuildClientHello($profile)
    $r = [probe.Core.TlsEngine]::PerformProbe($TargetHost, $Port, $chBytes, $TimeoutMs)

    if ($r.Success) {
        Write-Host "  SUCCESS" -ForegroundColor Green
        Write-Host "  Negotiated Protocol: $($r.NegotiatedVersionName) (0x$($r.NegotiatedVersion.ToString('X4')))" -ForegroundColor Green
        Write-Host "  Negotiated Cipher:   $($r.NegotiatedCipherName) (0x$($r.NegotiatedCipher.ToString('X4')))" -ForegroundColor Green
    } elseif ($r.IsHelloRetryRequest) {
        $groupName = [probe.Core.TlsEngine]::GetGroupName($r.ServerKeyShareGroup)
        Write-Host "  HELLO RETRY REQUEST - server requested $groupName (0x$($r.ServerKeyShareGroup.ToString('X4')))" -ForegroundColor Yellow
    } else {
        Write-Host "  FAILED - $($r.ErrorMessage)" -ForegroundColor Red
    }

    Write-Host ""
    Write-Host "==========================================================" -ForegroundColor Cyan
    Write-Host " PROBE EXECUTION SUMMARY" -ForegroundColor Cyan
    Write-Host "==========================================================" -ForegroundColor Cyan

    [pscustomobject]@{
        RunName           = "Custom Profile"
        Success           = $r.Success
        TcpConnectMs      = $r.TcpConnectMilliseconds
        FirstResponseMs   = $r.FirstResponseByteMilliseconds
        TotalProbeMs      = $r.TotalProbeMilliseconds
        RecordType        = $r.RecordType
        HandshakeType     = $r.HandshakeType
        NegotiatedVersion = $r.NegotiatedVersionName
        NegotiatedCipher  = $r.NegotiatedCipherName
        AlertDescription  = $r.AlertDescription
        ErrorMessage      = $r.ErrorMessage
    } | Format-Table -AutoSize

    Write-Host "==========================================================" -ForegroundColor Cyan
    Write-Host " INFERRED ENDPOINT POLICY" -ForegroundColor Cyan
    Write-Host "==========================================================" -ForegroundColor Cyan

    if ($r.Success) {
        Write-Host " - [Inference] Endpoint accepts custom ClientHello fingerprint" -ForegroundColor Green
        Write-Host " - [Inference] Endpoint negotiated version: $($r.NegotiatedVersionName)" -ForegroundColor Green
    } elseif ($r.IsHelloRetryRequest) {
        Write-Host " - [Inference] Endpoint requested a second ClientHello; automatic HRR continuation is pending." -ForegroundColor Yellow
    } else {
        Write-Host " - [Inference] Custom probe failed: $($r.AlertDescription)$($r.ErrorMessage)" -ForegroundColor Yellow
    }

} else {
    # Adaptive diagnostic mode - full 4-scenario state machine
    Write-Host "Running Adaptive Diagnostic Pipeline (Chrome -> Firefox -> Legacy)..." -ForegroundColor Yellow

    $report = [probe.Core.TlsDiagnosticsEngine]::RunDiagnostics($TargetHost, $Port, $TimeoutMs)

    Write-Host ""
    Write-Host "==========================================================" -ForegroundColor Cyan
    Write-Host " PROBE EXECUTION SUMMARY" -ForegroundColor Cyan
    Write-Host "==========================================================" -ForegroundColor Cyan

    $results = @()
    foreach ($run in $report.Runs) {
        $results += [pscustomobject]@{
            RunName           = $run.RunName
            Success           = $run.Success
            TcpConnectMs      = if ($null -ne $run.Result) { $run.Result.TcpConnectMilliseconds } else { $null }
            FirstResponseMs   = if ($null -ne $run.Result) { $run.Result.FirstResponseByteMilliseconds } else { $null }
            TotalProbeMs      = if ($null -ne $run.Result) { $run.Result.TotalProbeMilliseconds } else { $null }
            RecordType        = if ($null -ne $run.Result) { $run.Result.RecordType } else { "" }
            HandshakeType     = if ($null -ne $run.Result) { $run.Result.HandshakeType } else { "" }
            NegotiatedVersion = if ($null -ne $run.Result) { $run.Result.NegotiatedVersionName } else { "" }
            NegotiatedCipher  = if ($null -ne $run.Result) { $run.Result.NegotiatedCipherName } else { "" }
            AlertDescription  = if ($null -ne $run.Result) { $run.Result.AlertDescription } else { "" }
            ErrorMessage      = if ($null -ne $run.Result) { $run.Result.ErrorMessage } else { "" }
        }
    }
    $results | Format-Table -AutoSize

    Write-Host "==========================================================" -ForegroundColor Cyan
    Write-Host " INFERRED ENDPOINT POLICY" -ForegroundColor Cyan
    Write-Host "==========================================================" -ForegroundColor Cyan

    foreach ($inference in $report.Inferences) {
        Write-Host " - [Inference] $inference" -ForegroundColor Green
    }
}
