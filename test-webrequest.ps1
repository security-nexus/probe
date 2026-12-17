param(
    [switch] $useProxy,
    [switch] $authProxy,
    [switch] $getcerts,
    [parameter(Mandatory=$True)] $url,
    [parameter(Mandatory=$false)] $proxyURI,
    [parameter(Mandatory=$false)] $certPath = "$([Environment]::GetFolderPath("Desktop"))\Certinfo.p7b",
    [parameter(Mandatory=$false)] $ErrPath = "$([Environment]::GetFolderPath("Desktop"))\PolicyErrors.txt"
)

$scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $PSCommandPath }
Import-Module (Join-Path $scriptDir "probeEngine.psm1") -Force

$response = Invoke-TlsWebRequest `
    -Url $url `
    -Method GET `
    -CaptureCertificates:$getcerts `
    -IgnoreCertificateErrors `
    -UseProxy:$useProxy `
    -ProxyUri $proxyURI `
    -UseDefaultProxyCredentials:$authProxy

if ($getcerts) {
    $certDirectory = Split-Path -Parent $certPath
    if ([string]::IsNullOrWhiteSpace($certDirectory)) {
        $certDirectory = (Get-Location).Path
    }

    Save-TlsCertificateArtifacts `
        -Response $response `
        -Pkcs7Path $certPath `
        -PolicyErrorsPath $ErrPath `
        -IndividualCertificateDirectory $certDirectory `
        -IndividualCertificateBaseName "Certinfo"
}
elseif ($response.PolicyErrors) {
    Write-Host "SSL Errors: $($response.PolicyErrors)"
}

if ($response.ResponseBody) {
    Write-Output $response.ResponseBody
}
elseif ($response.ErrorMessage) {
    Write-Output $response.ErrorMessage
}
