function Test-TlsEndpoint {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $Uri,
        [switch] $Insecure,
        [int] $TimeoutMs = 8000
    )

    $scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $PSCommandPath }
    Import-Module (Join-Path $scriptDir "probeEngine.psm1") -Force

    $report = Invoke-TlsSslProtocolMatrix -Uri $Uri -TimeoutMs $TimeoutMs -IgnoreCertificateErrors:$Insecure

    [pscustomobject]@{
        TargetUri          = $Uri
        PlaintextOn443     = [pscustomobject]@{
            IsPlaintextLikely = $report.PlaintextOn443.IsPlaintext
            Note = $report.PlaintextOn443.Note
            Snippet = $report.PlaintextOn443.Snippet
        }
        Tls13Only          = $report.Tls13Only
        Tls12Only          = $report.Tls12Only
        Tls12or13          = $report.Tls12Or13
        TlsNoSni_Tls12or13 = $report.TlsNoSniTls12Or13
        Note               = "ClientHello cipher list is not exposed by SslStream; use packet capture to see offered suites."
    }
}

# Example usage
$result = Test-TlsEndpoint -Uri "https://example.com/" -TimeoutMs 8000
$result | Format-List

# To inspect error chains:
# $result.Tls13Only.ErrorChain | Format-Table
