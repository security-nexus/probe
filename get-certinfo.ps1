param(
    [switch] $useProxy,
    [switch] $authProxy,
    [parameter(Mandatory=$True)] $url,
    [parameter(Mandatory=$false)] $proxyURI,
    [parameter(Mandatory=$false)] $certPath = "$([Environment]::GetFolderPath("Desktop"))\Certinfo.p7b",
    [parameter(Mandatory=$false)] $ErrPath = "$([Environment]::GetFolderPath("Desktop"))\PolicyErrors.txt"
)

$scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $PSCommandPath }
Import-Module (Join-Path $scriptDir "probeEngine.psm1") -Force

$certDirectory = Split-Path -Parent $certPath
if ([string]::IsNullOrWhiteSpace($certDirectory)) {
    $certDirectory = (Get-Location).Path
}

$response = Invoke-TlsWebRequest `
    -Url $url `
    -Method GET `
    -CaptureCertificates `
    -IgnoreCertificateErrors `
    -UseProxy:$useProxy `
    -ProxyUri $proxyURI `
    -UseDefaultProxyCredentials:$authProxy

Save-TlsCertificateArtifacts `
    -Response $response `
    -Pkcs7Path $certPath `
    -PolicyErrorsPath $ErrPath `
    -IndividualCertificateDirectory $certDirectory `
    -IndividualCertificateBaseName "Certinfo"

if ($response.ResponseBody) {
    Write-Host $response.ResponseBody
}
elseif ($response.ErrorMessage) {
    Write-Host "Error: $($response.ErrorMessage)"
}
