function Invoke-RawTlsHttp {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $HostName,
        [int] $Port = 443,
        [ValidateSet("GET","POST","PUT","DELETE","HEAD","OPTIONS","PATCH")] [string] $Method = "GET",
        [string] $Path = "/",
        [hashtable] $Headers = @{},
        [string] $Body = "",
        [int] $TimeoutMs = 8000,
        [string] $Sni = $null,
        [System.Security.Authentication.SslProtocols] $AllowedProtocols =
            ([System.Security.Authentication.SslProtocols]::Tls12 -bor [System.Security.Authentication.SslProtocols]::Tls13),
        [switch] $Insecure
    )

    $scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $PSCommandPath }
    Import-Module (Join-Path $scriptDir "probeEngine.psm1") -Force

    $sniName = if ($Sni) { $Sni } else { $HostName }

    $response = Invoke-TlsRawHttp `
        -TargetHost $HostName `
        -Port $Port `
        -Method $Method `
        -Path $Path `
        -Headers $Headers `
        -Body $Body `
        -Sni $sniName `
        -AllowedProtocols $AllowedProtocols `
        -TimeoutMs $TimeoutMs `
        -IgnoreCertificateErrors:$Insecure

    [pscustomobject]$response.Handshake | Format-List | Out-String | Write-Host

    return $response.ResponseText
}

# Example: GET
$response = Invoke-RawTlsHttp -HostName "example.com" -Path "/" -Method GET
$response.Substring(0, [Math]::Min(500, $response.Length)) | Write-Host

# Example: POST
# $resp2 = Invoke-RawTlsHttp -HostName "httpbin.org" -Path "/post" -Method POST -Body '{"hello":"world"}' `
#     -Headers @{ "Accept"="application/json" }
# $resp2 | Write-Host
