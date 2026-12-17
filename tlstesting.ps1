# Paste into PowerShell ISE, then run:
#   Test-Tls443 -Uri "https://host.example.com/"            # normal
#   Test-Tls443 -Uri "https://1.2.3.4/" -Sni "host.example.com"  # IP target + SNI override
#   Test-Tls443 -Uri "https://host/" -Insecure             # ignore cert errors (diagnostics)

function Test-Tls443 {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)] [string]$Uri,
    [string]$Sni,
    [int]$TimeoutMs = 8000,
    [switch]$Insecure
  )

  $scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $PSCommandPath }
  Import-Module (Join-Path $scriptDir "probeEngine.psm1") -Force

  $report = Invoke-TlsSslProtocolMatrix -Uri $Uri -Sni $Sni -TimeoutMs $TimeoutMs -IgnoreCertificateErrors:$Insecure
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
    TLS13_Only      = $report.Tls13Only
    TLS12_Only      = $report.Tls12Only
    TLS12or13       = $report.Tls12Or13
    TLS12or13_NoSNI = $report.TlsNoSniTls12Or13
    Note  = "Windows/Schannel: cannot advertise unsupported cipher suites per-connection via SslStream; use packet capture for ClientHello suite list."
  }
}
