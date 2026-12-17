function Test-Tls443Diag {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)] [string]$Uri,
    [string]$Sni,
    [int]$TimeoutMs = 8000,
    [switch]$Insecure,
    [int]$SchannelLookbackSeconds = 90
  )

  $scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $PSCommandPath }
  Import-Module (Join-Path $scriptDir "probeEngine.psm1") -Force

  $report = Invoke-TlsSslAlpnDiagnostics `
    -Uri $Uri `
    -Sni $Sni `
    -TimeoutMs $TimeoutMs `
    -IgnoreCertificateErrors:$Insecure `
    -SchannelLookbackSeconds $SchannelLookbackSeconds

  $targetUri = [Uri]$Uri
  $targetHostName = $targetUri.DnsSafeHost
  $port = if ($targetUri.IsDefaultPort) { 443 } else { $targetUri.Port }
  $sniName = if ($Sni) { $Sni } else { $targetHostName }

  [pscustomobject]@{
    Target = $Uri
    Host   = $targetHostName
    Port   = $port
    SNI    = $sniName
    PlaintextProbe = [pscustomobject]@{
      PlaintextLikely = $report.PlaintextOn443.IsPlaintext
      Note = $report.PlaintextOn443.Note
      Snippet = $report.PlaintextOn443.Snippet
    }
    TLS_Both_NoALPN  = $report.TlsBothNoAlpn
    TLS_Both_h11     = $report.TlsBothHttp11
    TLS_Both_h2      = $report.TlsBothH2
    TLS12_h11        = $report.Tls12Http11
    TLS13_h2         = $report.Tls13H2
    TLS_NoSNI        = $report.TlsNoSni
    SchannelNewEvents = $report.NewPlatformTlsEvents
    Note  = "If you need the exact offered cipher list (ClientHello), use packet capture; SslStream exposes negotiated cipher only."
  }
}
